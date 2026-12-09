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
from typing import Final, Protocol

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
# A body is parsed (to ask for billed usage, and by the recorder) only up to
# this size: parsing peaks at about 40 bytes of memory per body byte and holds
# the GIL. A larger model call is forwarded unchanged and its recording dropped.
MAX_PARSED_REQUEST_BYTES: Final[int] = 4 * 1024 * 1024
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

# Concurrent connections on one listener: headroom for a box's sessions,
# each with one model request in flight.
_MAX_CONNECTIONS: Final[int] = 16


class HostBudget:
    """Connections and request-body bytes shared by every listener on the host.

    One box at its per-listener cap must not exhaust the process that serves
    every other box: a connection or a body over the host-wide budget is shed
    with the same retryable 503.
    """

    def __init__(self, *, max_connections: int, max_body_bytes: int) -> None:
        if min(max_connections, max_body_bytes) <= 0:
            raise ValueError("invalid relay host budget")
        self._lock = threading.Lock()
        self._connections = max_connections
        self._bytes = max_body_bytes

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


# The fixed answer to a connection over the cap. 503 is in the box's
# replay ladder, so a shed connection is backpressure rather than a
# failed review, and `Connection: close` frames the empty body without
# spending a handler thread.
_SHED_RESPONSE: Final[bytes] = (
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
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


ObserverFactory = Callable[
    [str, str, bytes, httpx.Response | None, datetime, float], ExchangeObserver | None
]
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


def _canonical_path(target: str, url: httpx.URL) -> bool:
    """Whether the target's path is exactly the path forwarded upstream.

    A dot segment, a doubled slash or a percent-escape in the path would be
    normalised (by the relay or the provider) to a path other than the one the
    relay matched, so a billed call could escape recording; such a target is
    refused instead.
    """
    path = target.split("?", 1)[0]
    return "%" not in path and "//" not in path and url.path == path


def _request_billed_usage(body: bytes) -> bytes:
    """Best-effort OpenRouter usage request; retain an unusable or large body verbatim."""
    if len(body) > MAX_PARSED_REQUEST_BYTES:
        return body
    try:
        from seceng_common.json_codec import dumps
        from seceng_common.relay.exchange import _json_object

        document = _json_object(body)
        usage = document.get("usage", {})
        if not isinstance(usage, dict):
            return body
        if usage.get("include") is True:
            return body
        document["usage"] = {**usage, "include": True}
        rewritten = dumps(document).encode("utf-8")
        return rewritten if len(rewritten) <= _MAX_REQUEST_BODY_BYTES else body
    except Exception:
        return body


class _RelayServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """One relay: the listening socket plus the key and client its handlers share."""

    daemon_threads = True
    block_on_close = False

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
        budget = self.server.budget
        if budget is not None and not budget.acquire_bytes(length):
            if self.server.metrics is not None:
                self.server.metrics.record("refused")
            logger.warning("model relay: over the host request budget; answering 503")
            # Read the body away in small pieces first: closing with it unread
            # would reset the connection, and the box would never see the 503.
            with suppress(OSError):
                remaining = length
                while remaining > 0 and (piece := self.rfile.read(min(remaining, 65536))):
                    remaining -= len(piece)
                self.wfile.write(_SHED_RESPONSE)
            self.close_connection = True
            return
        try:
            self._forward_body(method, target, length)
        finally:
            if budget is not None:
                budget.release_bytes(length)

    def _forward_body(self, method: str, target: str, length: int) -> None:
        body = self.rfile.read(length) if length > 0 else b""
        # A box that hangs up mid-body must not have a truncated request forwarded.
        if len(body) != length:
            self._refuse(HTTPStatus.BAD_REQUEST, method, target, "truncated request body")
            return
        try:
            url = _origin.join(target)
        except httpx.InvalidURL:
            self._refuse(HTTPStatus.BAD_REQUEST, method, target, "unparsable request target")
            return
        if not _canonical_path(target, url):
            self._refuse(HTTPStatus.BAD_REQUEST, method, target, "non-canonical request target")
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
        # Decided once, here, on the canonical path; the recorder is only
        # created for a call this names.
        observe_model_call = (
            self.server.observer_factory is not None and method == "POST" and url.path in MODEL_APIS
        )
        if observe_model_call:
            # Observe raw response bytes; a provider that ignores this
            # preference is explicitly counted as a recording drop.
            drop = drop | {"accept-encoding"}
        headers = [
            (name, value) for name, value in self.headers.items() if name.lower() not in drop
        ]
        if observe_model_call:
            headers.append(("Accept-Encoding", "identity"))
            body = _request_billed_usage(body)
        headers.append(("Authorization", f"Bearer {self.server.relay_api_key}"))
        request = self.server.relay_client.build_request(method, url, headers=headers, content=body)
        observed_at = datetime.now(UTC)
        started = time.monotonic()
        observer = (
            self._observer(method, url.path, body, None, observed_at, started)
            if observe_model_call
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
    ) -> ExchangeObserver | None:
        if self.server.observer_factory is None:
            return None
        try:
            return self.server.observer_factory(
                method, target, body, upstream, observed_at, started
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
