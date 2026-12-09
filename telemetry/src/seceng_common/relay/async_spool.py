"""Bounded asynchronous recording for the relay spool."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any

from seceng_common.json_codec import dumps, loads
from seceng_common.relay.spool import RelaySpool

#: The bytes that may wait for the writer before a new record is dropped.
DEFAULT_QUEUED_BYTES = 64 * 1024 * 1024
#: What the writer allows for writing a record, per MiB of it, before a cut: it
#: starts none it might not finish in time. Parsing, scrubbing and encoding a
#: record took up to 0.69 s a MiB on an idle host; this leaves room for a busy one.
CUT_SECONDS_PER_MIB = 2.0
#: What a cut allows for syncing and closing the spool, and the writer for a small record.
CUT_SECONDS = 1.0


class AsyncRelaySpool:
    """Move spool writes off the forwarding path, with bounded queued bytes.

    ``submit`` accepts immutable JSON bytes and ``submit_record`` an already built
    record the caller no longer changes, with its size if the caller knows it;
    neither waits, nor transfers file or network operations to the caller. A
    record is dropped, and counted, only when ``max_queued_bytes`` already wait:
    a burst of records is queued whole. The writer takes everything queued in
    one pass and syncs the spool once per pass, not once per record. A
    successful submission is not a durability acknowledgement: callers must
    wait for a successful close before merging.

    ``cut`` closes the spool behind the records written so far, for its owner
    to claim while records are still to come: the writer finishes the record
    in hand, and every record after it, queued or still to come, is written to
    the spool ``late_spool`` opens, beside it, when the first of them arrives.
    ``cut_by`` sets when a cut must be done by: from then on the writer starts
    no record it might not write in time, and cuts instead.
    """

    def __init__(
        self,
        spool: RelaySpool,
        *,
        max_record_bytes: int,
        max_queued_bytes: int = DEFAULT_QUEUED_BYTES,
        late_spool: Callable[[], RelaySpool] | None = None,
    ) -> None:
        if type(max_record_bytes) is not int or max_record_bytes <= 0:
            raise ValueError("invalid record size")
        if type(max_queued_bytes) is not int or max_queued_bytes <= 0:
            raise ValueError("invalid queue size")
        self._spool = spool
        self._max_record_bytes = max_record_bytes
        self._max_queued_bytes = max_queued_bytes
        self._lock = threading.Lock()
        self._ready = threading.Condition(self._lock)
        self._items: deque[tuple[Any, int]] = deque()
        # Held while a record is written, so a cut lands between two records.
        self._write = threading.Lock()
        self._queued_bytes = 0
        self._unwritten = 0
        self._closed = False
        self._dropped = 0
        self._rejected = 0
        self._usable = False
        self._late_spool = late_spool
        self._late: RelaySpool | None = None
        self._cut_by: float | None = None
        self._cut_asked = False
        self._cut_done = False
        self._cut_whole = False
        self._thread = threading.Thread(target=self._run, name="relay-spool", daemon=True)
        self._thread.start()

    def submit(self, record: bytes) -> bool:
        """Queue an immutable record immediately, or count it as dropped."""
        if not isinstance(record, bytes) or len(record) > self._max_record_bytes:
            return self._refuse()
        return self._put(record, len(record))

    def submit_record(self, record: dict[str, Any], size: int | None = None) -> bool:
        """Queue a built record without serialising it when ``size`` says how big it is.

        The spool bounds its written size; ``size`` only charges the queue.
        """
        if not isinstance(record, dict):
            return self._refuse()
        if size is None:
            try:
                size = len(dumps(record))
            except Exception:
                return self._refuse()
        if type(size) is not int or size < 0:
            return self._refuse()
        return self._put(record, size)

    def _refuse(self) -> bool:
        with self._lock:
            self._dropped += 1
            self._rejected += 1
        return False

    def _put(self, record: Any, size: int) -> bool:
        with self._lock:
            # A record larger than the whole bound still goes in alone, behind an empty queue.
            if self._closed or (
                self._queued_bytes and self._queued_bytes + size > self._max_queued_bytes
            ):
                self._dropped += 1
                self._rejected += 1
                return False
            self._items.append((record, size))
            self._queued_bytes += size
            self._unwritten += 1
            self._ready.notify()
            return True

    def _run(self) -> None:
        stopped = False
        try:
            while True:
                with self._ready:
                    while not self._items and not self._closed:
                        self._ready.wait()
                    if not self._items:
                        stopped = True
                        return
                    batch, self._items = self._items, deque()
                unsynced: RelaySpool | None = None
                for record, size in batch:
                    try:
                        with self._write:
                            if not self._cut_done and self._must_cut(size):
                                self._close_main()
                            target = self._target()
                            value: Any = record if isinstance(record, dict) else loads(record)
                            if not isinstance(value, dict):
                                raise ValueError("record must be an object")
                            if target.append(value, sync=False):
                                unsynced = target
                    except Exception:
                        with self._lock:
                            self._dropped += 1
                    finally:
                        with self._lock:
                            self._queued_bytes -= size
                            self._unwritten -= 1
                            self._ready.notify_all()
                if unsynced is not None:
                    # One sync for the pass; a failed one leaves the spool unusable. A cut
                    # already synced the spool it closed.
                    with self._write:
                        if unsynced is self._late or not self._cut_done:
                            unsynced.sync()
        finally:
            # A writer that died midway leaves records unwritten: the spool is not whole.
            with self._write:
                if self._cut_done:
                    self._usable = (self._late is None or self._late.close()) and stopped
                else:
                    self._usable = self._spool.close() and stopped

    def _must_cut(self, size: int) -> bool:
        """Whether a cut is asked for, or due before a record of ``size`` bytes could be written."""
        if self._cut_asked:
            return True
        if self._cut_by is None:
            return False
        allowed = CUT_SECONDS + CUT_SECONDS_PER_MIB * size / (1 << 20)
        return time.monotonic() + allowed > self._cut_by

    def _close_main(self) -> None:
        """Sync and close the spool behind what is written; call it holding ``_write``."""
        synced = self._spool.sync()
        whole = self._spool.close() and synced
        with self._lock:
            self._cut_whole, self._cut_done = whole, True
            self._ready.notify_all()

    def _target(self) -> RelaySpool:
        """The spool the writer writes to: the late one, opened now if need be, after a cut."""
        if not self._cut_done:
            return self._spool
        if self._late is None:
            if self._late_spool is None:
                raise ValueError("no late spool")
            self._late = self._late_spool()
        return self._late

    def cut_by(self, deadline: float) -> None:
        """Have the writer cut rather than start a record it might not write by ``deadline``.

        ``deadline`` is on the ``time.monotonic`` clock.
        """
        with self._ready:
            self._cut_by = deadline

    def cut(self, timeout: float) -> bool:
        """Close the spool behind the records written so far; write the rest to the late spool.

        Waits up to ``timeout`` for the record the writer has in hand, never for
        the records queued behind it. Returns whether the spool was closed whole:
        then its owner may claim it, as the durable prefix of everything recorded.
        If the record in hand outlasts ``timeout``, the writer cuts once it is
        written. Without ``late_spool``, the records after the cut are dropped and
        counted. After ``close`` nothing is cut. Asking again returns the same cut.
        """
        with self._ready:
            if self._cut_done:
                return self._cut_whole
            if self._closed and not self._cut_asked:
                return False
            self._cut_asked = True
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            # The writer cuts before its next record; it may take the lock back first.
            if self._write.acquire(timeout=min(0.02, max(0.0, deadline - time.monotonic()))):
                try:
                    if not self._cut_done:
                        self._close_main()
                    return self._cut_whole
                finally:
                    self._write.release()
            with self._ready:
                if self._cut_done:
                    return self._cut_whole
            if time.monotonic() >= deadline:
                return False

    @property
    def was_cut(self) -> bool:
        """Whether the spool was cut: records after the cut go to the late spool."""
        with self._ready:
            return self._cut_done

    def wait_written(self, timeout: float) -> bool:
        """Wait up to ``timeout`` until every accepted record is written, or a cut is done."""
        deadline = time.monotonic() + max(0.0, timeout)
        with self._ready:
            while self._unwritten and not self._cut_done:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._ready.wait(remaining)
            return True

    def close(self, timeout: float | None) -> bool:
        """Wait up to ``timeout`` (``None``: until drained) for writes; false: do not merge yet."""
        with self._ready:
            self._closed = True
            self._ready.notify()
        self._thread.join(timeout=None if timeout is None else max(0.0, timeout))
        return not self._thread.is_alive() and self._usable

    @property
    def finished(self) -> bool:
        """Whether the writer has stopped, including a permanent spool failure."""
        return not self._thread.is_alive()

    @property
    def pending(self) -> int:
        """Records accepted but not yet written: what is lost if the writer never drains."""
        with self._lock:
            return self._unwritten

    @property
    def queued_bytes(self) -> int:
        """Bytes accepted and not yet written."""
        with self._lock:
            return self._queued_bytes

    @property
    def rejected(self) -> int:
        """Records rejected synchronously, also counted by the caller's recorder."""
        with self._lock:
            return self._rejected

    @property
    def dropped(self) -> int:
        with self._lock:
            dropped = self._dropped
        late = self._late
        return dropped + self._spool.dropped + (late.dropped if late is not None else 0)
