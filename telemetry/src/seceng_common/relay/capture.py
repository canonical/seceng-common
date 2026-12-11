"""Bounded lifecycle for one sandbox's optional relay recording."""

from __future__ import annotations

import threading
import time
from datetime import datetime
from functools import partial
from urllib.parse import urlsplit

import httpx

from seceng_common.genai import model_call_parent
from seceng_common.names import ATTRIBUTION as _NAME
from seceng_common.relay.async_exchange import AsyncRelayExchange
from seceng_common.relay.async_spool import CUT_SECONDS, AsyncRelaySpool
from seceng_common.relay.http import (
    MAX_PARSED_REQUEST_BYTES,
    HostBudget,
    SlotPriority,
    StreamBytes,
    normalised_path,
    upstream_api,
)
from seceng_common.relay.result import CaptureResult as CaptureResult
from seceng_common.trace_context import valid_span_id


class RelayCapture:
    """Make nonblocking observers and wait for their scrubbed spool on close.

    One instance belongs to one sandbox registration. The caller supplies an
    already private, scrubbed spool and explicit attribution. The relay calls
    it for every request it forwards, with the API kind it decided, and each
    is counted in ``observed`` and recorded once: a model call whole, any
    other request (or a model call body over ``MAX_PARSED_REQUEST_BYTES``,
    never parsed) as a short record without content.
    """

    def __init__(
        self,
        spool: AsyncRelaySpool,
        *,
        role: str,
        conversation: str,
        key_name: str,
        attempt: int,
        max_active: int,
        queue_size: int,
        max_chunk_bytes: int,
        max_request_bytes: int,
        max_response_bytes: int,
        max_event_bytes: int,
        parent_span_id: str | None = None,
        budget: HostBudget | None = None,
        priority: SlotPriority | None = None,
    ) -> None:
        if (
            any(
                not isinstance(value, str) or not _NAME.fullmatch(value)
                for value in (role, conversation, key_name)
            )
            or type(attempt) is not int
            or attempt < 0
            or (parent_span_id is not None and not valid_span_id(parent_span_id))
            or any(
                type(value) is not int or value <= 0
                for value in (
                    max_active,
                    queue_size,
                    max_chunk_bytes,
                    max_request_bytes,
                    max_response_bytes,
                    max_event_bytes,
                )
            )
        ):
            raise ValueError("invalid relay capture configuration")
        self._spool = spool
        self._role = role
        self._conversation = conversation
        self._key_name = key_name
        self._attempt = attempt
        self._parent_span_id = parent_span_id
        # The host's parse slots, which every listener's recorders and spool writers share.
        self._budget = budget
        # This sandbox's place in their queue, which its spool writer may share.
        self._priority = priority or (budget.priority() if budget is not None else None)
        self._max_active = max_active
        self._queue_size = queue_size
        self._max_chunk_bytes = max_chunk_bytes
        self._max_request_bytes = max_request_bytes
        self._max_response_bytes = max_response_bytes
        self._max_event_bytes = max_event_bytes
        self._condition = threading.Condition()
        self._closing = False
        self._listener_attached = False
        self._listener_stopped = False
        self._unsafe_handlers = False
        self._active = 0
        # Observed calls whose upstream call has not ended: what a cut may cut short.
        self._streaming = 0
        self._observed = 0
        self._dropped = 0

    def on_relay_start(self) -> None:
        with self._condition:
            self._listener_attached = True

    def on_relay_shutdown(self, drained: bool) -> None:
        with self._condition:
            self._listener_stopped = True
            self._unsafe_handlers = not drained
            self._condition.notify_all()

    def prioritise(self) -> None:
        """Put this sandbox's parses, and its spool writes if they share its priority, first.

        From now on they take the next free host parse slot ahead of other
        boxes'. Deregistration calls it before it stops the listener.
        """
        if self._priority is not None:
            self._priority.set()

    @property
    def spool_finished(self) -> bool:
        """Whether a failed drain is final or its spool writer is still running."""
        return self._spool.finished

    def _complete(self, success: bool) -> None:
        with self._condition:
            self._active -= 1
            if not success:
                self._dropped += 1
            self._condition.notify_all()

    def _ended(self) -> None:
        """An observed call's upstream call ended: its record is on its way."""
        with self._condition:
            self._streaming -= 1
            self._condition.notify_all()

    def __call__(
        self,
        method: str,
        target: str,
        body: bytes,
        response: httpx.Response | None,
        observed_at: datetime,
        started: float,
        api: str | None = None,
        /,
        *,
        stream_bytes: StreamBytes | None = None,
    ) -> _PendingCapture | None:
        """Create the observer of one forwarded request immediately.

        ``stream_bytes`` charges a recorded stream's parsed events to the
        listener's share of the host byte budget.
        """
        try:
            path = normalised_path(urlsplit(target).path)
        except ValueError:
            path = "/"
        kind = api if api in {"chat", "responses", "other"} else upstream_api(method, path)
        with self._condition:
            self._observed += 1
            if self._closing or self._active >= self._max_active:
                self._dropped += 1
                return None
            self._active += 1
            self._streaming += 1
        content = kind != "other" and len(body) <= MAX_PARSED_REQUEST_BYTES
        pending = _PendingCapture(
            self,
            kind,
            body,
            observed_at,
            started,
            method=method,
            path=path,
            content=content,
            stream_bytes=stream_bytes,
        )
        if response is not None:
            pending.on_response(response)
        return pending

    def _start_exchange(
        self,
        api: str,
        body: bytes,
        response: httpx.Response | None,
        observed_at: datetime,
        started: float,
        *,
        method: str,
        path: str,
        content: bool,
        stream_bytes: StreamBytes | None = None,
    ) -> AsyncRelayExchange | None:
        try:
            encoding = (
                response.headers.get("content-encoding", "").strip().lower() if response else ""
            )
            # A compressed response cannot be read: the request is still
            # recorded, as a short record without its usage.
            readable = encoding in {"", "identity"}
            content_type = response.headers.get("content-type", "") if response else ""
            return AsyncRelayExchange(
                body,
                queue_size=self._queue_size,
                max_chunk_bytes=self._max_chunk_bytes,
                started_at=observed_at,
                started_monotonic=started,
                on_complete=self._complete,
                exchange_options={
                    "api": api,
                    "role": self._role,
                    "conversation": self._conversation,
                    "key_name": self._key_name,
                    "provider": "openrouter",
                    "attempt": self._attempt,
                    "parent_span_id": self._parent_span_id,
                    "model_traceparent": model_call_parent(),
                    "sink": self._spool,
                    "max_request_bytes": self._max_request_bytes,
                    "max_response_bytes": self._max_response_bytes,
                    "max_event_bytes": self._max_event_bytes,
                    "streaming": content_type.lower().split(";", 1)[0].strip()
                    == "text/event-stream",
                    "generation_id": response.headers.get("x-generation-id") if response else None,
                    "method": method,
                    "path": path,
                    "content": content and readable,
                    "parse_response": readable,
                    "parsing": partial(self._budget.parsing, self._priority)
                    if self._budget is not None
                    else None,
                    "stream_bytes": stream_bytes,
                },
            )
        except Exception:
            self._complete(False)
            return None

    def close(self, timeout: float) -> CaptureResult:
        """After stopping the listener, drain pending exchanges and close the spool.

        Within ``timeout``, it waits for every call whose upstream call ended to
        hand its record over, and for the spool writer to write them. A call still
        running when the listener stopped, or a record not written in time, is
        cut: the spool is closed behind the records written so far, and the result
        is not drained. The cut waits only for the record the writer has in hand,
        and the writer starts none it might not finish by the deadline, so the
        spool is unlocked by then. ``spool_usable`` then says whether the cut
        closed it whole, so its owner can claim those records as its durable
        prefix; the records after them go to the late spool. Once cut, a later
        close reports drained when every record is written and the late spool
        closed.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        self.prioritise()
        cut_before = self._spool.was_cut
        self._spool.cut_by(deadline)
        # The waits leave the cut its sync and close, or what is left if less.
        waits = deadline - min(CUT_SECONDS, max(0.0, timeout) / 2)
        with self._condition:
            self._closing = True
            running = self._listener_attached and (
                not self._listener_stopped or self._unsafe_handlers
            )
            while self._active > (self._streaming if running else 0):
                remaining = waits - time.monotonic()
                if remaining <= 0:
                    break
                self._condition.wait(remaining)
            drained = not running and not self._active
            observed, dropped = self._observed, self._dropped
        written = self._spool.wait_written(waits - time.monotonic())
        # A cut while waiting means the spool holds less than every record.
        if not (drained and written and (cut_before or not self._spool.was_cut)):
            whole = self._spool.cut(deadline - time.monotonic())
            return CaptureResult(observed, dropped, self._spool.dropped, False, whole)
        usable = self._spool.close(max(0.0, deadline - time.monotonic()))
        return CaptureResult(
            observed, dropped, self._spool.dropped, True, usable, self._spool.rejected
        )


class _PendingCapture:
    """Track a forwarded request before upstream headers exist."""

    def __init__(
        self,
        session: RelayCapture,
        api: str,
        body: bytes,
        observed_at: datetime,
        started: float,
        *,
        method: str,
        path: str,
        content: bool,
        stream_bytes: StreamBytes | None = None,
    ) -> None:
        self._session = session
        self._stream_bytes = stream_bytes
        self._api = api
        self._method = method
        self._path = path
        self._content = content
        self._body = body
        self._observed_at = observed_at
        self._started = started
        self._exchange: AsyncRelayExchange | None = None
        self._started_recording = False
        self._finished = False

    def _start(self, response: httpx.Response | None) -> None:
        if not self._started_recording:
            self._started_recording = True
            self._exchange = self._session._start_exchange(
                self._api,
                self._body,
                response,
                self._observed_at,
                self._started,
                method=self._method,
                path=self._path,
                content=self._content,
                stream_bytes=self._stream_bytes,
            )

    def on_response(self, response: httpx.Response) -> None:
        self._start(response)

    def feed(self, chunk: bytes) -> bool:
        return self._exchange.feed(chunk) if self._exchange is not None else False

    def finish(self, *, status_code: int | None, error_class: str | None = None) -> None:
        self._start(None)
        if self._exchange is not None:
            self._exchange.finish(status_code=status_code, error_class=error_class)
        if not self._finished:
            self._finished = True
            self._session._ended()
