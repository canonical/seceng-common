"""Bound response observation away from the relay's forwarding thread."""

from __future__ import annotations

import math
import queue
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime
from typing import Any

from seceng_common.relay.exchange import RelayExchange

_STOP = object()


class AsyncRelayExchange:
    """Queue immutable chunks without waiting for parsing or spool writes.

    The caller owns the HTTP stream. Call `feed` after forwarding each chunk
    and `finish` when it ends; both return immediately. Deregistration must
    call `close` and then close the asynchronous spool before it is merged.
    A full queue drops the whole observation, never silently recording a
    partial call.

    Each observed call gets its own thread, bounded by the capture's
    ``max_active``. Measured on Python 3.12, a whole small observation costs
    about 0.3 ms, of which starting and joining the thread is about 90 us:
    nothing beside a model call of seconds, so no pool is kept.
    """

    def __init__(
        self,
        request: bytes,
        *,
        queue_size: int,
        max_chunk_bytes: int,
        exchange_options: dict[str, Any],
        started_at: datetime | None = None,
        started_monotonic: float | None = None,
        on_complete: Callable[[bool], None] | None = None,
    ) -> None:
        if (
            not isinstance(request, bytes)
            or type(queue_size) is not int
            or type(max_chunk_bytes) is not int
            or queue_size <= 0
            or max_chunk_bytes <= 0
            or (
                started_monotonic is not None
                and (
                    type(started_monotonic) not in (int, float)
                    or not math.isfinite(started_monotonic)
                    or started_monotonic < 0
                )
            )
            or (
                started_at is not None
                and (not isinstance(started_at, datetime) or started_at.utcoffset() is None)
            )
        ):
            raise ValueError("invalid exchange bounds")
        self._queue_size = queue_size
        # One slot beyond the bound, for the stop marker.
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=queue_size + 1)
        self._max_chunk_bytes = max_chunk_bytes
        self._lock = threading.Lock()
        self._closed = False
        self._dropped = False
        self._result = False
        self._status: int | None = None
        self._error: str | None = None
        self._started = time.monotonic() if started_monotonic is None else started_monotonic
        self._latency: float | None = None
        self._finished_at: datetime | None = None
        self._request = request
        self._options = dict(exchange_options)
        self._options["observed_at"] = started_at or datetime.now(UTC)
        self._on_complete = on_complete
        self._thread = threading.Thread(target=self._run, name="relay-exchange", daemon=True)
        self._thread.start()

    def feed(self, chunk: bytes) -> bool:
        """Queue one chunk immediately; false means the observation is lost."""
        with self._lock:
            if self._closed or self._dropped:
                return False
            if not isinstance(chunk, bytes) or len(chunk) > self._max_chunk_bytes:
                self._dropped = True
                return False
            if self._queue.qsize() >= self._queue_size:
                self._dropped = True
                return False
            self._queue.put_nowait(chunk)
            return True

    def finish(self, *, status_code: int | None, error_class: str | None = None) -> None:
        """Stop submissions without waiting for the recording thread."""
        with self._lock:
            if not self._closed:
                self._status = status_code
                self._error = error_class
                self._latency = max(0.0, time.monotonic() - self._started)
                self._finished_at = datetime.now(UTC)
                self._closed = True
                self._queue.put_nowait(_STOP)

    def _run(self) -> None:
        exchange: RelayExchange | None = None
        try:
            exchange = RelayExchange(self._request, **self._options)
            # The parsed request is no longer needed here once the exchange has it.
            self._request = b""
            while (chunk := self._queue.get()) is not _STOP:
                if self._dropped:
                    # Lost already: it holds nothing, and none of the budget, from here on.
                    exchange.discard()
                exchange.feed(chunk)
            with self._lock:
                dropped, status, error = self._dropped, self._status, self._error
                latency, finished_at = self._latency, self._finished_at
            if not dropped:
                self._result = exchange.finish(
                    status_code=status,
                    error_class=error,
                    latency_seconds=latency,
                    finished_at=finished_at,
                )
        except Exception:
            self._result = False
        finally:
            if exchange is not None:
                with suppress(Exception):
                    exchange.discard()
            if self._on_complete is not None:
                with suppress(Exception):
                    self._on_complete(self._result)

    def close(self, timeout: float) -> bool:
        """Wait boundedly for a finished observation; false means do not merge it."""
        with self._lock:
            if not self._closed:
                return False
        self._thread.join(timeout=max(0.0, timeout))
        return not self._thread.is_alive() and self._result
