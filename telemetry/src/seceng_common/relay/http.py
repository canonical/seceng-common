"""Pinned-origin host relay for an isolated sandbox's model traffic.

The host owns the credential and a per-sandbox Unix listener. An LXD proxy
device can expose that listener to a sandbox with no direct provider route.
The listener strips the sandbox credential, forwards only to OpenRouter and
supports an optional bounded recording observer. The control service
(:mod:`seceng_common.relay.control`) registers listeners and their spools.

The temporary directory must be visible in the LXD daemon's mount namespace.
"""

from __future__ import annotations

import logging
import math
import os
import re
import socket
import socketserver
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, suppress
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Final, Protocol
from urllib.parse import unquote

import httpx

from seceng_common.relay.errors import RelayError
from seceng_common.relay.metrics import Outcome, RelayMetrics
from seceng_common.worker_io import trace_httpx_client

logger = logging.getLogger(__name__)

# The pinned upstream: every forwarded request lands here, on
# the same origin the provider documents, whatever target the box names.
UPSTREAM_ORIGIN: Final[str] = "https://openrouter.ai"
_origin = httpx.URL(UPSTREAM_ORIGIN)

# Go's `SockaddrUnix` takes at most 107 bytes for a unix socket path, and
# snap-confined LXD dials the host through the 21-byte
# `/var/lib/snapd/hostfs` prefix in front of the path the worker sees, so
# the served path must stay within 86 bytes; refusing early names the
# budget instead of surfacing it as an opaque connect failure inside LXD.
_SOCKET_PATH_MAX_BYTES: Final[int] = 86

# The upstream client's timeouts. The 900 s read timeout exceeds the box's
# own turn-stall bound so the box's watchdog stays the authority on stalled
# turns; here it only reclaims a handler thread that would otherwise wait on
# a silent upstream forever.
_CONNECT_TIMEOUT_SECONDS: Final[float] = 30.0
_READ_TIMEOUT_SECONDS: Final[float] = 900.0
_WRITE_TIMEOUT_SECONDS: Final[float] = 60.0
_POOL_TIMEOUT_SECONDS: Final[float] = 30.0

# Bounds that keep a compromised box from exhausting the worker process,
# which serves other activities while the relay runs. The largest
# legitimate request body is one chat completion carrying a session's
# history: at about four bytes per token, a one-million-token context is
# about 4 MiB, so 16 MiB refuses only a bug or a hostile request -- and
# 413 is deliberately outside the box's replay ladder, because a retry
# cannot make the request fit.
_MAX_REQUEST_BODY_BYTES: Final[int] = 16 * 1024 * 1024
# The recorder parses a body only up to this size: parsing peaks at about 40
# bytes of memory per body byte and holds the GIL. A larger model call is
# recorded briefly. The relay never parses a request to forward it.
MAX_PARSED_REQUEST_BYTES: Final[int] = 4 * 1024 * 1024
#: Whole bodies parsed at once on the host, by every listener together: the
#: recorder's parse of a call's request and response, of a large stream event,
#: and the spool writer's parse of the record it writes.
PARSE_SLOTS: Final[int] = 2
#: How long the recorder waits for a parse slot before it records a call briefly.
PARSE_WAIT_SECONDS: Final[float] = 30.0
#: A call, stream event or record of at most this many bytes is parsed without
#: a slot: at ``PARSE_EXPANSION`` it takes at most 6.4 MiB, and a listener
#: observes at most its ``max_active`` calls at once.
SMALL_PARSE_BYTES: Final[int] = 64 * 1024
#: Peak memory of one slot's work, per byte of a body at the parse cap. The
#: costliest is the spool writer's: the record parsed and its scrubbed copy, 94
#: bytes a byte for a body of empty objects. A parse alone takes about 42.
PARSE_EXPANSION: Final[int] = 100
#: Memory a content-recorded stream's parsed events take, per byte of stream.
#: Measured, chat deltas of a token take 5.6, Responses text deltas 4.2 and
#: tool-call argument deltas 8.6; counted as 10. A stream's bytes are charged
#: at this rate against its listener's share of the host byte budget as they
#: arrive, so a box's long streams cannot take the memory that serves the
#: other boxes.
STREAM_EXPANSION: Final[int] = 10
#: The default memory limit of the relay's unit, which its budgets derive from.
DEFAULT_MEMORY_MAX_BYTES: Final[int] = 2 * 1024 * 1024 * 1024
#: One listener may hold at most this fraction of the host's request bytes, so
#: one box cannot take the whole budget from the others: 64 MiB of 256.
LISTENER_SHARE: Final[int] = 4


def host_request_bytes(memory_max: int) -> int:
    """The request bytes every listener may hold at once, for a relay limited to ``memory_max``.

    An eighth of it, so that with every parse slot at work on a body at the
    parse cap (``PARSE_SLOTS`` x ``PARSE_EXPANSION`` x
    ``MAX_PARSED_REQUEST_BYTES``, 800 MiB) the bodies and the slots' work stay
    under three quarters of the limit, where the unit's ``MemoryHigh`` starts
    reclaiming. 2 GiB gives 256 MiB: 1056 MiB of 1536, which leaves the rest
    to the interpreter, its threads and the recording queues.
    """
    budget = memory_max // 8
    parsing = PARSE_SLOTS * PARSE_EXPANSION * MAX_PARSED_REQUEST_BYTES
    # One request at the relay's cap must fit in a listener's share, or its 503 never ends.
    if budget // LISTENER_SHARE < _MAX_REQUEST_BODY_BYTES or budget + parsing > memory_max * 3 // 4:
        raise ValueError("relay memory limit too small for its budgets")
    return budget


#: The ``error_class`` an observer is finished with when the provider completed
#: a call but the box hung up before receiving all of it.
CLIENT_DISCONNECTED: Final[str] = "ClientDisconnected"
#: The model API each recorded request target names.
MODEL_APIS: Final[dict[str, str]] = {
    "/api/v1/chat/completions": "chat",
    "/api/v1/responses": "responses",
}
_CONTENT_LENGTH = re.compile(r"[0-9]{1,19}\Z")

# The box socket's own timeout: a box that stops sending its request or
# stops reading its response for this long loses the connection. Waiting
# on the upstream never touches the box socket, so the upstream read
# timeout above is unaffected.
_BOX_IO_TIMEOUT_SECONDS: Final[float] = 60.0
# A request body must arrive whole within this long of the read starting,
# however steadily it trickles in: a box sending a byte a minute would
# otherwise hold its share of the host budget for good. A box on the
# host's own socket sends 16 MiB in well under a second.
_BODY_DEADLINE_SECONDS: Final[float] = 60.0
# The most of a body read from the socket at once.
_BODY_PIECE_BYTES: Final[int] = 1024 * 1024

# Concurrent connections on one listener: headroom for a box's sessions,
# each with one model request in flight.
_MAX_CONNECTIONS: Final[int] = 16


class HostBudget:
    """Connections, request-body bytes and body parses shared by every listener on the host.

    One box at its per-listener cap must not exhaust the process that serves
    every other box: a connection or a body over the host-wide budget is shed
    with the same retryable 503, and so is a body that would take one
    listener past ``listener_bytes``, a quarter of the bytes, while the other
    listeners are served. A content-recorded stream's parsed events are
    charged to the same bytes and share as they arrive
    (``STREAM_EXPANSION``); one that would go past either keeps only its
    usage from then on. At most ``parse_slots`` whole bodies over
    ``SMALL_PARSE_BYTES`` are parsed at once; a recorder that waits
    ``parse_wait`` seconds without a slot records its call briefly, with the
    usage of a small response or event. No request waits for a slot to be
    forwarded. A sandbox being deregistered goes first: once its
    :class:`SlotPriority` is set, its parses and spool writes take the next
    free slot ahead of every other waiter, so the records of its finished
    calls are written before its drain ends. ``counts`` says how often each
    happened.
    """

    def __init__(
        self,
        *,
        max_connections: int,
        max_body_bytes: int,
        parse_slots: int = PARSE_SLOTS,
        parse_wait: float = PARSE_WAIT_SECONDS,
    ) -> None:
        if min(max_connections, max_body_bytes, parse_slots) <= 0 or not parse_wait >= 0:
            raise ValueError("invalid relay host budget")
        self._lock = threading.Lock()
        self._connections = max_connections
        self._bytes = max_body_bytes
        self.max_body_bytes = max_body_bytes
        self.listener_bytes = max_body_bytes // LISTENER_SHARE
        self._slots = threading.Condition()
        self._free = parse_slots
        # Waiters by the priority they wait under (None for none).
        self._waiting: dict[SlotPriority | None, int] = {}
        self._parse_wait = parse_wait
        self._counts = dict.fromkeys(SHED_COUNTS, 0)

    def priority(self) -> SlotPriority:
        """A sandbox's place in the slot queue, ahead of every other box's once set."""
        return SlotPriority(self)

    def _prioritise(self, priority: SlotPriority) -> None:
        with self._slots:
            priority._set = True
            # Its waiters, and the others they now go before, look again.
            self._slots.notify_all()

    def _take(self, timeout: float | None, priority: SlotPriority | None) -> bool:
        """Take a slot within ``timeout`` (None: however long it takes); return whether one was."""
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        with self._slots:
            self._waiting[priority] = self._waiting.get(priority, 0) + 1
            try:
                while not self._free or not (
                    (priority is not None and priority._set)
                    or not any(p is not None and p._set for p in self._waiting)
                ):
                    remaining = None if deadline is None else deadline - time.monotonic()
                    if remaining is not None and remaining <= 0:
                        return False
                    self._slots.wait(remaining)
                self._free -= 1
                return True
            finally:
                if self._waiting[priority] == 1:
                    del self._waiting[priority]
                else:
                    self._waiting[priority] -= 1
                if priority is not None and priority._set:
                    # The waiters it went before may take a slot again.
                    self._slots.notify_all()

    def _give(self) -> None:
        with self._slots:
            self._free += 1
            self._slots.notify_all()

    @contextmanager
    def parsing(self, priority: SlotPriority | None = None) -> Iterator[bool]:
        """Hold a parse slot for one whole-body parse; yield whether one was free in time."""
        held = self._take(self._parse_wait, priority)
        if not held:
            self.count("parse_fallbacks")
        try:
            yield held
        finally:
            if held:
                self._give()

    @contextmanager
    def record_slot(self, priority: SlotPriority | None = None) -> Iterator[None]:
        """Hold a parse slot to write a recorded call, waiting as long as it takes.

        Every slot holder's work is local and finite, so the wait ends; a
        record is never dropped for want of a slot.
        """
        self._take(None, priority)
        try:
            yield
        finally:
            self._give()

    def count(self, name: str) -> None:
        with self._lock:
            self._counts[name] += 1

    def counts(self) -> dict[str, int]:
        """How many requests each limit shed or degraded since the relay started."""
        with self._lock:
            return dict(self._counts)

    def acquire_connection(self) -> bool:
        with self._lock:
            if self._connections <= 0:
                return False
            self._connections -= 1
            return True

    def release_connection(self) -> None:
        with self._lock:
            self._connections += 1

    def acquire_bytes(self, count: int) -> bool:
        with self._lock:
            if count > self._bytes:
                return False
            self._bytes -= count
            return True

    def release_bytes(self, count: int) -> None:
        with self._lock:
            self._bytes += count


class SlotPriority:
    """One sandbox's place in the host's parse-slot queue: ahead of every other box once set.

    Set when the sandbox is deregistered. Its waits for a slot, those already
    waiting included, then go before every wait that is not set; only the
    slots' current holders are waited for. Waits that are all set, or none,
    take turns as before.
    """

    def __init__(self, budget: HostBudget) -> None:
        self._budget = budget
        self._set = False

    def set(self) -> None:
        self._budget._prioritise(self)

    @property
    def is_set(self) -> bool:
        return self._set


#: What ``HostBudget.counts`` reports: parses skipped for want of a slot, so the
#: call was recorded briefly, bodies that missed their deadline, bodies over a
#: listener's share, and streams whose content stopped being recorded at the
#: byte budget.
SHED_COUNTS: Final[tuple[str, ...]] = (
    "parse_fallbacks",
    "body_timeouts",
    "listener_refusals",
    "stream_fallbacks",
)
#: Charges and releases parsed stream bytes against a listener's share of the
#: host byte budget; a charge that would go past it returns false.
StreamBytes = tuple[Callable[[int], bool], Callable[[int], None]]

# The fixed answer to a connection over the cap. 503 is in the box's
# replay ladder, so a shed connection is backpressure rather than a
# failed review, and `Connection: close` frames the empty body without
# spending a handler thread.
_SHED_RESPONSE: Final[bytes] = (
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
)
# The answer to a body past its deadline; the connection closes, as the rest
# of the body may still be on its way. Both box clients retry a 408.
_BODY_TIMEOUT_RESPONSE: Final[bytes] = (
    b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
)

# Hop-by-hop headers never cross a proxy in either direction, plus the
# `Connection` tokens each side asked to drop. `Host`, `Content-Length`,
# and `Authorization` are also rebuilt rather than forwarded: the relay
# pins the origin, re-frames the body, and owns the credential.
_HOP_BY_HOP: Final[frozenset[str]] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_PINNED_REQUEST_HEADERS: Final[frozenset[str]] = _HOP_BY_HOP | {
    "host",
    "content-length",
    "authorization",
}


class ExchangeObserver(Protocol):
    """An optional, nonblocking observer; it never owns the forwarding path."""

    def feed(self, chunk: bytes) -> bool: ...

    def finish(self, *, status_code: int | None, error_class: str | None = None) -> None: ...


#: Called for every forwarded request with its method, the normalised path
#: sent upstream, its body, the response if known, when and the monotonic time it
#: started, and its API kind (``chat``, ``responses`` or ``other``).
class ObserverFactory(Protocol):
    """Creates the observer of one forwarded request."""

    def __call__(
        self,
        method: str,
        path: str,
        body: bytes,
        response: httpx.Response | None,
        observed_at: datetime,
        started: float,
        api: str,
        /,
        *,
        stream_bytes: StreamBytes | None = ...,
    ) -> ExchangeObserver | None: ...


SpanFactory = Callable[[], AbstractContextManager[object]]


@contextmanager
def _safe_span(factory: SpanFactory | None) -> Iterator[None]:
    """Instrumentation failures never alter the forwarded request."""
    manager = None
    if factory is not None:
        try:
            candidate = factory()
            candidate.__enter__()
            manager = candidate
        except Exception as exc:
            logger.warning(
                "model relay: request span unavailable",
                extra={"error.class": type(exc).__name__},
            )
    try:
        yield
    except BaseException as exc:
        if manager is not None:
            with suppress(Exception):
                manager.__exit__(type(exc), exc, exc.__traceback__)
        raise
    else:
        if manager is not None:
            with suppress(Exception):
                manager.__exit__(None, None, None)


def _connection_tokens(values: list[str] | str | None) -> frozenset[str]:
    """The header names every `Connection` header lists for dropping.

    `Connection: close, X-Foo` means both `close` and `X-Foo` are
    hop-by-hop; honouring the list -- of every Connection header, not only
    the first -- is what keeps a client from smuggling a header through.
    """
    if values is None:
        return frozenset()
    joined = values if isinstance(values, str) else ",".join(values)
    return frozenset(token.strip().lower() for token in joined.split(",") if token.strip())


def normalised_path(path: str) -> str:
    """The path a provider serves for one the relay forwards, to classify and record it.

    Percent-escapes are decoded, ``;`` parameters, empty and dot segments
    dropped, and case folded, so a disguised model call is told apart from any
    other request only by what it reaches.
    """
    segments: list[str] = []
    for segment in unquote(path).split("/"):
        segment = segment.split(";", 1)[0]
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    return ("/" + "/".join(segments)).casefold()


def upstream_api(method: str, path: str) -> str:
    """A forwarded request's kind, decided once: ``chat``, ``responses`` or ``other``."""
    api = MODEL_APIS.get(normalised_path(path)) if method.upper() == "POST" else None
    return api or "other"


class _RelayServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """One relay: the listening socket plus the key and client its handlers share."""

    daemon_threads = True
    block_on_close = False
    # A box opens up to eight calls at once. Past socketserver's backlog of 5,
    # a connect made while the accept loop is busy fails with EAGAIN, before
    # the connection cap can answer it with its retryable 503.
    request_queue_size = socket.SOMAXCONN

    def __init__(
        self,
        socket_path: str,
        handler: type[BaseHTTPRequestHandler],
        *,
        api_key: str,
        client: httpx.Client,
        observer_factory: ObserverFactory | None = None,
        span_factory: SpanFactory | None = None,
        metrics: RelayMetrics | None = None,
        budget: HostBudget | None = None,
    ) -> None:
        super().__init__(socket_path, handler)
        self.relay_api_key = api_key
        self.relay_client = trace_httpx_client(client)
        self.observer_factory = observer_factory
        self.span_factory = span_factory
        self.metrics = metrics
        self.budget = budget
        # This listener's request bytes, held to its share of the host budget.
        self._body_lock = threading.Lock()
        self._body_bytes = 0
        self._slots = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        self._handlers = threading.Condition()
        self._active_handlers = 0

    # typeshed types socketserver's request arguments for datagram servers
    # too, where they carry a (bytes, socket) tuple; a unix stream server
    # always hands its handlers a connected socket, so the narrowed types
    # are the true ones.
    def process_request(  # type: ignore[override]
        self, request: socket.socket, client_address: str
    ) -> None:
        """Take one slot per connection; shed the connection over the cap.

        The slot is released by `process_request_thread` when the
        connection's handler ends, so a box that hangs up mid-stream
        cannot hold it.
        """

        host_slot = self.budget is None or self.budget.acquire_connection()
        if not host_slot or not self._slots.acquire(blocking=False):
            if host_slot and self.budget is not None:
                self.budget.release_connection()
            if self.metrics is not None:
                self.metrics.record("refused")
            logger.warning(
                "model relay: over the connection limit; answering 503",
                extra={"count": _MAX_CONNECTIONS},
            )
            with suppress(OSError):
                request.sendall(_SHED_RESPONSE)
            self.shutdown_request(request)
            return
        try:
            with self._handlers:
                self._active_handlers += 1
            super().process_request(request, client_address)
        except BaseException:
            self._release_slot()
            raise

    def acquire_body_bytes(self, count: int) -> bool:
        """Reserve a body's bytes within this listener's share; false sheds it."""
        if self.budget is None:
            return True
        with self._body_lock:
            if self._body_bytes + count > self.budget.listener_bytes:
                return False
            self._body_bytes += count
            return True

    def release_body_bytes(self, count: int) -> None:
        if self.budget is not None:
            with self._body_lock:
                self._body_bytes -= count

    def hold_stream_bytes(self, count: int) -> bool:
        """Charge parsed stream bytes as a body's are; false, and counted, past either bound."""
        if self.budget is None:
            return True
        if self.acquire_body_bytes(count):
            if self.budget.acquire_bytes(count):
                return True
            self.release_body_bytes(count)
        self.budget.count("stream_fallbacks")
        return False

    def release_stream_bytes(self, count: int) -> None:
        if self.budget is not None:
            self.release_body_bytes(count)
            self.budget.release_bytes(count)

    def _release_slot(self) -> None:
        with self._handlers:
            self._active_handlers -= 1
            self._handlers.notify_all()
        self._slots.release()
        if self.budget is not None:
            self.budget.release_connection()

    def process_request_thread(  # type: ignore[override]
        self, request: socket.socket, client_address: str
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release_slot()

    def wait_until_idle(self, timeout: float) -> bool:
        """Wait boundedly for accepted connections after the listener stops."""
        deadline = time.monotonic() + timeout
        with self._handlers:
            while self._active_handlers:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._handlers.wait(remaining)
            return True

    def handle_error(  # type: ignore[override]
        self, request: socket.socket, client_address: str
    ) -> None:
        """Log one WARNING naming only the exception class, never a traceback.

        Anything a handler raises past `_relay`'s `httpx.HTTPError` branch
        lands here, including a disconnected client without an observer or
        a bug. `_relay`'s `finally` has already closed the upstream response,
        and the
        `shutdown_request` that follows closes the box connection without
        a terminator, so the failure still reads as a cut the box replays.
        The default handle_error prints a traceback to stderr -- the
        journal under systemd -- outside the one-WARNING contract.
        """

        exception = sys.exc_info()[1]
        # handle_error is called only from inside socketserver's except
        # block, so the exception is always present.
        assert exception is not None
        logger.warning(
            "model relay: handler raised; closing the connection",
            extra={"error.class": exception.__class__.__name__},
        )


class _RelayHandler(BaseHTTPRequestHandler):
    """Forward one box connection to the pinned origin.

    Every method the model clients use shares `_relay`; the stdlib answers
    any other method (CONNECT included) with 501 on its own. The access log
    is silenced -- failure logging is WARNING-level and names only the
    method, the path without its query, and the failure, never a body,
    header, query string, or the key.
    """

    protocol_version = "HTTP/1.1"
    timeout = _BOX_IO_TIMEOUT_SECONDS
    server: _RelayServer

    def log_message(self, format: str, *args: object) -> None:
        return None

    def do_GET(self) -> None:
        self._relay()

    def do_POST(self) -> None:
        self._relay()

    def do_PUT(self) -> None:
        self._relay()

    def do_PATCH(self) -> None:
        self._relay()

    def do_DELETE(self) -> None:
        self._relay()

    def do_HEAD(self) -> None:
        self._relay()

    def do_OPTIONS(self) -> None:
        self._relay()

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # Includes malformed requests and methods rejected by the stdlib parser.
        if self.server.metrics is not None:
            self.server.metrics.record("transport_error" if code in (502, 504) else "refused")
        super().send_error(code, message, explain)

    def _relay(self) -> None:
        with _safe_span(self.server.span_factory):
            self._forward()

    def _forward(self) -> None:
        method = self.command
        target = self.path
        # The request target must be origin-form: the box's clients send
        # only paths, and an absolute-form target or a bare authority is
        # not a request the relay interprets on their behalf.
        if not target.startswith("/"):
            self._refuse(
                HTTPStatus.BAD_REQUEST, method, target, "origin-form request target required"
            )
            return
        # The stdlib handler does not decode chunked request bodies, and
        # the box's clients send `Content-Length`; any transfer coding would
        # be misread as the raw stream, so it is refused rather than guessed.
        codings = [v.strip().lower() for v in self.headers.get_all("Transfer-Encoding") or []]
        if any(coding not in {"", "identity"} for coding in codings):
            self._refuse(
                HTTPStatus.LENGTH_REQUIRED,
                method,
                target,
                "chunked request bodies are not forwarded",
            )
            return
        # Only plain ASCII digits, and one value: int() would also accept "+1_0"
        # or non-ASCII digits, and two different lengths make the framing ambiguous.
        lengths = self.headers.get_all("Content-Length") or ["0"]
        if len(set(lengths)) != 1 or not _CONTENT_LENGTH.fullmatch(lengths[0].strip()):
            self._refuse(HTTPStatus.BAD_REQUEST, method, target, "unparsable Content-Length")
            return
        length = int(lengths[0].strip())
        # Refused before the read, so a huge Content-Length costs one
        # warning instead of the worker's memory.
        if length > _MAX_REQUEST_BODY_BYTES:
            self._refuse(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                method,
                target,
                "request body over the relay's cap",
            )
            return
        deadline = time.monotonic() + _BODY_DEADLINE_SECONDS
        budget = self.server.budget
        if not self.server.acquire_body_bytes(length):
            if budget is not None:
                budget.count("listener_refusals")
            self._shed(length, deadline, listener=True)
            return
        if budget is not None and not budget.acquire_bytes(length):
            self.server.release_body_bytes(length)
            self._shed(length, deadline, listener=False)
            return
        held = True

        def release() -> None:
            nonlocal held
            if held:
                held = False
                self.server.release_body_bytes(length)
                if budget is not None:
                    budget.release_bytes(length)

        try:
            body = self._read_body(length, deadline)
            if body is None:
                # Freed before the answer, which a box that stopped reading may never take.
                release()
                if budget is not None:
                    budget.count("body_timeouts")
                if self.server.metrics is not None:
                    self.server.metrics.record("refused")
                logger.warning("model relay: request body past its deadline; answering 408")
                with suppress(OSError):
                    self.wfile.write(_BODY_TIMEOUT_RESPONSE)
                self.close_connection = True
                return
            self._forward_body(method, target, length, body)
        finally:
            release()

    def _read_body(self, length: int, deadline: float) -> bytes | None:
        """Read the body by its deadline; None past it, fewer bytes if the box hung up.

        Each socket read still times out after the box socket's own timeout.
        """
        pieces: list[bytes] = []
        missing = length
        try:
            while missing > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self.connection.settimeout(min(_BOX_IO_TIMEOUT_SECONDS, remaining))
                piece = self.rfile.read1(min(missing, _BODY_PIECE_BYTES))
                if not piece:
                    break
                pieces.append(piece)
                missing -= len(piece)
        except TimeoutError:
            return None
        finally:
            self.connection.settimeout(_BOX_IO_TIMEOUT_SECONDS)
        return b"".join(pieces)

    def _shed(self, length: int, deadline: float, *, listener: bool) -> None:
        """Answer the retryable 503 for a body over the listener's share or the host's budget."""
        if self.server.metrics is not None:
            self.server.metrics.record("refused")
        if listener:
            logger.warning("model relay: over the listener's share; answering 503")
        else:
            logger.warning("model relay: over the host request budget; answering 503")
        # Read the body away first, by its deadline: closing with it unread
        # would reset the connection, and the box would never see the 503.
        with suppress(OSError):
            missing = length
            while missing > 0 and (remaining := deadline - time.monotonic()) > 0:
                self.connection.settimeout(min(_BOX_IO_TIMEOUT_SECONDS, remaining))
                if not (piece := self.rfile.read1(min(missing, 65536))):
                    break
                missing -= len(piece)
            self.connection.settimeout(_BOX_IO_TIMEOUT_SECONDS)
            self.wfile.write(_SHED_RESPONSE)
        self.close_connection = True

    def _forward_body(self, method: str, target: str, length: int, body: bytes) -> None:
        # A box that hangs up mid-body must not have a truncated request forwarded.
        if len(body) != length:
            self._refuse(HTTPStatus.BAD_REQUEST, method, target, "truncated request body")
            return
        try:
            url = _origin.join(target)
        except httpx.InvalidURL:
            self._refuse(HTTPStatus.BAD_REQUEST, method, target, "unparsable request target")
            return
        # The join's result is the host pin's security invariant. No input
        # the current stdlib parser produces reaches this refusal (a
        # network-path target arrives with its leading `//` collapsed,
        # gh-87389); it keeps a parser change in the stdlib or httpx from
        # shipping the key off the pinned origin.
        if (url.scheme, url.host, url.port) != (_origin.scheme, _origin.host, _origin.port):
            self._refuse(
                HTTPStatus.BAD_REQUEST,
                method,
                target,
                "the relay forwards only to its pinned origin",
            )
            return
        drop = _PINNED_REQUEST_HEADERS | _connection_tokens(self.headers.get_all("Connection"))
        # Every forwarded request is recorded; its kind is decided once, here,
        # on the path the provider serves, whatever the box spelled.
        observe = self.server.observer_factory is not None
        # The path exactly as sent: the provider decodes it once, and so do we.
        sent = url.raw_path.split(b"?", 1)[0].decode("ascii", "replace")
        api = upstream_api(method, sent)
        if observe:
            # Observe raw response bytes, so usage can be read; a provider that
            # ignores this preference still gets its request recorded, briefly.
            drop = drop | {"accept-encoding"}
        headers = [
            (name, value) for name, value in self.headers.items() if name.lower() not in drop
        ]
        if observe:
            headers.append(("Accept-Encoding", "identity"))
        headers.append(("Authorization", f"Bearer {self.server.relay_api_key}"))
        # The body goes as the box sent it, never parsed on the way: OpenRouter
        # reports usage and cost in every response without being asked.
        request = self.server.relay_client.build_request(method, url, headers=headers, content=body)
        observed_at = datetime.now(UTC)
        started = time.monotonic()
        observer = (
            self._observer(method, normalised_path(sent), body, None, observed_at, started, api)
            if observe
            else None
        )
        try:
            upstream = self.server.relay_client.send(request, stream=True)
        except httpx.TimeoutException as exc:
            self._finish_observer(observer, None, type(exc).__name__)
            self._refuse(HTTPStatus.GATEWAY_TIMEOUT, method, target, exc.__class__.__name__)
            return
        except httpx.HTTPError as exc:
            self._finish_observer(observer, None, type(exc).__name__)
            self._refuse(HTTPStatus.BAD_GATEWAY, method, target, exc.__class__.__name__)
            return
        if observer is not None:
            try:
                on_response = getattr(observer, "on_response", None)
                if on_response is not None:
                    on_response(upstream)
            except Exception:
                logger.warning("model relay: recording observer failed")
        failure: str | None = None
        try:
            if not self._stream(upstream, observer):
                # The provider finished and billed the call, but the box never got all of it.
                failure = CLIENT_DISCONNECTED
                logger.warning("model relay: box hung up before the response ended")
        except httpx.HTTPError as exc:
            failure = type(exc).__name__
            # The stream already crossed the wire as far as the box is
            # concerned, so there is no status to map: the connection ends
            # without the chunked terminator, which the box's bounded replay
            # classifies as `ModelAPIError` and replays. Writing a
            # terminator instead would make the cut read as a clean end and
            # fail a paid review as schema-invalid.
            logger.warning(
                "model relay: response cut mid-stream",
                extra={"error.class": exc.__class__.__name__},
            )
            self.close_connection = True
        except BaseException as exc:
            failure = type(exc).__name__
            raise
        finally:
            if self.server.metrics is not None:
                outcome: Outcome = (
                    "transport_error"
                    if failure and failure != CLIENT_DISCONNECTED
                    else ("success" if upstream.is_success else "upstream_error")
                )
                self.server.metrics.record(outcome)
            self._finish_observer(observer, upstream.status_code, failure)
            upstream.close()

    def _observer(
        self,
        method: str,
        target: str,
        body: bytes,
        upstream: httpx.Response | None,
        observed_at: datetime,
        started: float,
        api: str,
    ) -> ExchangeObserver | None:
        if self.server.observer_factory is None:
            return None
        try:
            # ``stream_bytes`` is passed only with a host budget, so a factory may leave it out.
            extra: dict[str, Any] = {}
            if self.server.budget is not None:
                extra["stream_bytes"] = (
                    self.server.hold_stream_bytes,
                    self.server.release_stream_bytes,
                )
            return self.server.observer_factory(
                method, target, body, upstream, observed_at, started, api, **extra
            )
        except Exception:
            logger.warning("model relay: recording observer unavailable")
            return None

    @staticmethod
    def _finish_observer(
        observer: ExchangeObserver | None, status: int | None, error: str | None
    ) -> None:
        if observer is not None:
            try:
                observer.finish(status_code=status, error_class=error)
            except Exception:
                logger.warning("model relay: recording observer failed")

    def _stream(self, upstream: httpx.Response, observer: ExchangeObserver | None = None) -> bool:
        """Write the upstream response through, re-framed and end-to-end except hop-by-hop.

        Returns whether the box received the whole response.

        The body is re-chunked rather than forwarded byte-identically:
        `Content-Length` never survives the pass (the relay owns the
        framing), and each upstream piece is one flushed chunk, so the box
        reads incrementally as the upstream streams. The `0\\r\\n\\r\\n`
        terminator is written only after the upstream body completes.
        """

        bodyless = (
            self.command == "HEAD"
            or upstream.status_code < 200
            or upstream.status_code in (204, 304)
        )
        connected = True
        try:
            self.send_response_only(upstream.status_code, upstream.reason_phrase)
            drop = (
                _HOP_BY_HOP
                | {"content-length"}
                | _connection_tokens(upstream.headers.get_list("Connection"))
            )
            # `multi_items()` preserves repeated end-to-end headers.
            for name, value in upstream.headers.multi_items():
                if name.lower() not in drop:
                    self.send_header(name, value)
            self.send_header("Connection", "close")
            if not bodyless:
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
        except OSError:
            if observer is None:
                raise
            connected = False
            self.close_connection = True
        if bodyless:
            return connected
        for piece in upstream.iter_raw():
            # A zero-length piece would frame the terminator mid-stream, so
            # only real bytes become chunks.
            if not piece:
                continue
            if connected:
                try:
                    self.wfile.write(f"{len(piece):X}\r\n".encode("ascii"))
                    self.wfile.write(piece)
                    self.wfile.write(b"\r\n")
                    self.wfile.flush()
                except OSError:
                    if observer is None:
                        raise
                    # The caller can time out or die while the provider keeps
                    # processing a paid request. Continue consuming its reply
                    # for the independent observer, bounded by upstream timeouts.
                    connected = False
                    self.close_connection = True
            if observer is not None:
                try:
                    observer.feed(piece)
                except Exception:
                    logger.warning("model relay: recording observer failed")
        if connected:
            try:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                if observer is None:
                    raise
                self.close_connection = True
                connected = False
        return connected

    def _refuse(self, status: HTTPStatus, method: str, target: str, detail: str) -> None:
        """Answer a box request with a mapped refusal, and log one WARNING for it.

        The box's bounded replay reads the mapped status: 502 for
        an upstream connect failure and 504 for a timeout, both retryable,
        and 400/411 for a request the relay will not forward. The log names
        the method, the path without its query, the status, and the detail --
        never a body, a header, or the key, all of which travel this path.
        """

        # Method, path and detail stay out of the operational log; the status
        # is a fixed message per class so the response can still be told apart.
        code = int(status)
        logger.warning(
            _REFUSALS.get(code, "model relay: request refused"),
            extra={"error.class": detail} if code in (502, 504) else {},
        )
        self.send_error(int(status))


_REFUSALS = {
    400: "model relay: request refused (400)",
    411: "model relay: request refused (411)",
    413: "model relay: request refused (413)",
    502: "model relay: upstream unreachable (502)",
    504: "model relay: upstream timed out (504)",
}


@contextmanager
def model_relay(
    *,
    api_key: str,
    transport: httpx.BaseTransport | None = None,
    observer_factory: ObserverFactory | None = None,
    observer_drain_timeout: float = 0.0,
    span_factory: SpanFactory | None = None,
    metrics: RelayMetrics | None = None,
    budget: HostBudget | None = None,
) -> Iterator[Path]:
    """Serve the model relay on a private unix socket; yield the socket path.

    ``budget``, shared by every listener of one host process, bounds their
    connections and request bodies together.

    The relay owns the socket location: a fresh 0700 directory it creates
    with `tempfile.mkdtemp` under the process temp dir (`$TMPDIR`, else
    `/tmp`), so nothing else on the host reaches the socket and one proxy
    device publishes exactly one socket into one box. On exit it stops
    serving, closes the upstream client, and removes the socket and its
    directory. By default it does not wait on in-flight streams. A recording
    observer with lifecycle callbacks can request a bounded drain using
    `observer_drain_timeout`; an unsuccessful drain must prevent spool merge.

    The temp dir must be a path in the host's root mount namespace:
    snap-confined LXD dials the socket from the LXD daemon's own mount
    namespace, through the `/var/lib/snapd/hostfs` prefix in front of the
    path the worker sees. A systemd private mount (`PrivateTmp=`,
    `TemporaryFileSystem=`, `PrivateMounts=`, `ProtectHome=tmpfs`) hides
    the socket from LXD, and every live review fails at its first box
    connection.

    `transport` is the test seam: the default upstream client honours the
    worker's environment (`trust_env`), so a deployment forward proxy
    applies at the relay; tests inject `httpx.MockTransport`.

    Raises `RelayError` when the temp directory cannot be
    created, the socket path exceeds the bytes a snap-confined LXD can
    dial, or the socket cannot be bound.
    """

    if (
        not isinstance(observer_drain_timeout, (int, float))
        or isinstance(observer_drain_timeout, bool)
        or not math.isfinite(observer_drain_timeout)
        or observer_drain_timeout < 0
    ):
        raise ValueError("invalid observer drain timeout")
    try:
        directory = Path(tempfile.mkdtemp(prefix="model-relay-"))
    except OSError as exc:
        raise RelayError(
            f"Could not create the model relay socket directory under "
            f"{tempfile.gettempdir()}: {exc}"
        ) from exc
    socket_path = directory / "relay.sock"
    if len(os.fsencode(str(socket_path))) > _SOCKET_PATH_MAX_BYTES:
        directory.rmdir()
        raise RelayError(
            f"The model relay socket path {str(socket_path)!r} exceeds the "
            f"{_SOCKET_PATH_MAX_BYTES}-byte budget a snap-confined LXD can "
            "dial; refusing to serve it."
        )
    client = httpx.Client(
        transport=transport,
        trust_env=True,
        follow_redirects=False,
        timeout=httpx.Timeout(
            connect=_CONNECT_TIMEOUT_SECONDS,
            read=_READ_TIMEOUT_SECONDS,
            write=_WRITE_TIMEOUT_SECONDS,
            pool=_POOL_TIMEOUT_SECONDS,
        ),
    )
    try:
        server = _RelayServer(
            str(socket_path),
            _RelayHandler,
            api_key=api_key,
            client=client,
            observer_factory=observer_factory,
            span_factory=span_factory,
            metrics=metrics,
            budget=budget,
        )
    except OSError as exc:
        client.close()
        directory.rmdir()
        raise RelayError(f"Could not bind the model relay socket: {exc}") from exc
    serve = threading.Thread(target=server.serve_forever, name="model-relay-accept", daemon=True)
    serve.start()
    lifecycle = getattr(observer_factory, "on_relay_start", None)
    if lifecycle is not None:
        try:
            lifecycle()
        except Exception:
            logger.warning("model relay: recording lifecycle unavailable")
    try:
        yield socket_path
    finally:
        # Stop accepting new requests first. An observer can ask for a
        # bounded drain; an undrained result must not be merged yet.
        server.shutdown()
        server.server_close()
        lifecycle = getattr(observer_factory, "on_relay_shutdown", None)
        drained = True
        if observer_factory is not None:
            drained = server.wait_until_idle(observer_drain_timeout)
        if lifecycle is not None:
            try:
                lifecycle(drained)
            except Exception:
                logger.warning("model relay: recording lifecycle failed")

        if drained:
            client.close()
        else:
            # The listener is gone but a provider may still finish a paid
            # request. Keep its HTTP client and observer alive; a short
            # deregistration deadline must not destroy the late response.
            def finish_late() -> None:
                try:
                    while not server.wait_until_idle(60.0):
                        pass
                    if lifecycle is not None:
                        try:
                            lifecycle(True)
                        except Exception:
                            logger.warning("model relay: recording lifecycle failed")
                    close_capture = getattr(observer_factory, "close", None)
                    if close_capture is not None:
                        try:
                            close_capture(5.0)
                        except Exception:
                            logger.warning("model relay: recording lifecycle failed")
                finally:
                    client.close()

            threading.Thread(target=finish_late, name="model-relay-late-drain", daemon=True).start()
        socket_path.unlink(missing_ok=True)
        directory.rmdir()
