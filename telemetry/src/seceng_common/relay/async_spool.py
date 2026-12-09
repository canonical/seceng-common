"""Bounded asynchronous recording for the relay spool."""

from __future__ import annotations

import json
import queue
import threading
from typing import Any

from seceng_common.relay.spool import RelaySpool
from seceng_common.relay.sse import _constant, _number, _unique_object


class AsyncRelaySpool:
    """Move spool writes off the forwarding path, with bounded queued bytes.

    ``submit`` accepts immutable JSON bytes and transfers no file or network
    operations to the caller. A successful submission is not a durability
    acknowledgement: callers must wait for a successful close before merging.
    """

    def __init__(self, spool: RelaySpool, *, queue_size: int, max_record_bytes: int) -> None:
        if type(queue_size) is not int or queue_size <= 0:
            raise ValueError("invalid queue size")
        if type(max_record_bytes) is not int or max_record_bytes <= 0:
            raise ValueError("invalid record size")
        self._spool = spool
        self._queue: queue.Queue[bytes] = queue.Queue(maxsize=queue_size)
        self._max_record_bytes = max_record_bytes
        self._lock = threading.Lock()
        self._closed = False
        self._dropped = 0
        self._rejected = 0
        self._usable = False
        self._thread = threading.Thread(target=self._run, name="relay-spool", daemon=True)
        self._thread.start()

    def submit(self, record: bytes) -> bool:
        """Queue an immutable record immediately, or count it as dropped."""
        with self._lock:
            if (
                self._closed
                or not isinstance(record, bytes)
                or len(record) > self._max_record_bytes
            ):
                self._dropped += 1
                self._rejected += 1
                return False
            try:
                self._queue.put_nowait(record)
            except queue.Full:
                self._dropped += 1
                self._rejected += 1
                return False
            return True

    def _run(self) -> None:
        try:
            while True:
                try:
                    record = self._queue.get(timeout=0.1)
                except queue.Empty:
                    with self._lock:
                        if self._closed and self._queue.empty():
                            break
                    continue
                try:
                    value: Any = json.loads(
                        record,
                        parse_float=_number,
                        parse_constant=_constant,
                        object_pairs_hook=_unique_object,
                    )
                    if not isinstance(value, dict):
                        raise ValueError("record must be an object")
                    self._spool.append(value)
                except Exception:
                    with self._lock:
                        self._dropped += 1
                finally:
                    self._queue.task_done()
        finally:
            self._usable = self._spool.close()

    def close(self, timeout: float) -> bool:
        """Wait up to ``timeout`` for writes; false means do not merge yet."""
        with self._lock:
            self._closed = True
        self._thread.join(timeout=max(0.0, timeout))
        return not self._thread.is_alive() and self._usable

    @property
    def finished(self) -> bool:
        """Whether the writer has stopped, including a permanent spool failure."""
        return not self._thread.is_alive()

    @property
    def pending(self) -> int:
        """Records accepted but not yet written: what is lost if the writer never drains."""
        return self._queue.unfinished_tasks

    @property
    def rejected(self) -> int:
        """Records rejected synchronously, also counted by the caller's recorder."""
        with self._lock:
            return self._rejected

    @property
    def dropped(self) -> int:
        with self._lock:
            dropped = self._dropped
        return dropped + self._spool.dropped
