"""Private, bounded staging for step records before timestamp-ordered merge."""

from __future__ import annotations

import hashlib
import threading
from datetime import UTC, datetime
from typing import Any

from seceng_common.genai import model_call_parent
from seceng_common.json_codec import dumps
from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.merge import JOURNAL_RECORD_TYPES
from seceng_common.scrubber import Scrubber


class StepJournal:
    """Stage scrubbed records off the caller's file-I/O path.

    The caller provisions an exclusive private spool and must drain it before
    claiming it. The journal does not upload, register, or infer attempt identity.
    Input is scrubbed before size truncation so the stored digest cannot reveal
    the digest of an unredacted credential.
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

    def _cut(self, value: Any) -> Any:
        if isinstance(value, str):
            data = value.encode("utf-8")
            if len(data) <= self._max_string_bytes:
                return value
            self._strings_cut += 1
            return {
                "text": data[: self._max_string_bytes].decode("utf-8", errors="ignore"),
                "sha256": hashlib.sha256(data).hexdigest(),
                "original_bytes": len(data),
            }
        if isinstance(value, list):
            return [self._cut(item) for item in value]
        if isinstance(value, dict):
            if any(len(key.encode("utf-8")) > max(256, self._max_string_bytes) for key in value):
                raise ValueError("oversize record key")
            return {key: self._cut(item) for key, item in value.items()}
        return value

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
            if kind == "llm_call":
                self._calls_submitted += int(accepted)
                self._calls_dropped += int(not accepted)
            return accepted

    def close(self, timeout: float) -> bool:
        """Drain queued records; false means the file cannot be merged yet."""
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
            }
