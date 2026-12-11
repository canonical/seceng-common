"""Private, bounded staging for step records before timestamp-ordered merge."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from seceng_common.genai import model_call_parent
from seceng_common.json_codec import dumps
from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.merge import JOURNAL_RECORD_TYPES
from seceng_common.scrubber import Scrubber
from seceng_common.transcript.limits import cut_strings

#: Records that take the current span as their parent when they name none.
_CHILD_RECORDS = frozenset({"llm_call", "tool_result", "decision", "patch"})


class StepJournal:
    """Stage scrubbed records off the caller's file-I/O path.

    The caller provisions an exclusive private spool and must drain it before
    claiming it. The journal does not upload, register, or infer attempt identity.
    Input is scrubbed before size truncation so the stored digest cannot reveal
    the digest of an unredacted credential. Inside :meth:`span_scope`, records
    with no parent take the open span as theirs; the scope is local to the task
    or thread, as for :meth:`TranscriptWriter.span`.
    """

    def __init__(self, sink: AsyncRelaySpool, scrubber: Scrubber, *, max_string_bytes: int) -> None:
        if type(max_string_bytes) is not int or max_string_bytes <= 0:
            raise ValueError("invalid journal string limit")
        self._model_parent = model_call_parent()
        self._sink = sink
        self._scrubber = scrubber
        self._max_string_bytes = max_string_bytes
        self._lock = threading.Lock()
        self._closed = False
        self._dropped = 0
        self._strings_cut = 0
        self._calls_submitted = 0
        self._calls_dropped = 0
        self._accepted = 0
        self._current_span: ContextVar[str | None] = ContextVar("step_journal_span", default=None)

    def _cut(self, value: Any) -> Any:
        clean, cut = cut_strings(value, self._max_string_bytes)
        self._strings_cut += cut
        return clean

    def current_span(self) -> str | None:
        """The span open in this task or thread, if any."""
        return self._current_span.get()

    @contextmanager
    def span_scope(self, span_id: str) -> Iterator[None]:
        """Make ``span_id`` the parent of records emitted in this task or thread."""
        token = self._current_span.set(span_id)
        try:
            yield
        finally:
            self._current_span.reset(token)

    def emit(
        self, kind: str, payload: dict[str, Any], *, timestamp: datetime | None = None
    ) -> bool:
        """Submit a record without raising or writing to disk on the caller's thread."""
        with self._lock:
            if self._closed:
                self._dropped += 1
                self._calls_dropped += int(kind == "llm_call")
                return False
            try:
                if kind not in JOURNAL_RECORD_TYPES or not isinstance(payload, dict):
                    raise ValueError
                when = datetime.now(UTC) if timestamp is None else timestamp
                if not isinstance(when, datetime) or when.utcoffset() is None:
                    raise ValueError
                span = self._current_span.get()
                if kind in _CHILD_RECORDS and span is not None and "parent_span_id" not in payload:
                    payload = {**payload, "parent_span_id": span}
                if kind == "llm_call" and "model_traceparent" not in payload:
                    # SDK recorders may finish on a thread without the activity context.
                    parent = model_call_parent() or self._model_parent
                    if parent:
                        payload = {**payload, "model_traceparent": parent}
                clean = self._cut(self._scrubber.value(payload))
                if set(clean).intersection({"schema_version", "seq", "ts", "record_type"}):
                    raise ValueError
                record = {
                    "ts": when.astimezone(UTC).isoformat(),
                    "record_type": kind,
                    "payload": clean,
                }
                accepted = self._sink.submit(dumps(record).encode())
            except Exception:
                accepted = False
                self._dropped += 1
            self._accepted += int(accepted)
            if kind == "llm_call":
                self._calls_submitted += int(accepted)
                self._calls_dropped += int(not accepted)
            return accepted

    def close(self, timeout: float | None) -> bool:
        """Drain queued records, waiting without bound for ``None``; false: not mergeable whole."""
        with self._lock:
            self._closed = True
        return self._sink.close(timeout)

    def counters(self) -> dict[str, int]:
        """Losses, plus model calls queued and refused, so a merge can count missing calls."""
        with self._lock:
            return {
                "dropped": self._dropped + self._sink.dropped,
                "strings_cut": self._strings_cut,
                "llm_calls_submitted": self._calls_submitted,
                "llm_calls_refused": self._calls_dropped,
                "pending": self._sink.pending,
                # Accepted by the sink, and refused here or by it: every other record
                # reaches the file unless the writer or the spool fails.
                "accepted": self._accepted,
                "refused": self._dropped + self._sink.rejected,
            }
