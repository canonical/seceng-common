"""Write and summarize scrubbed vmp.transcript.v1 records."""

from __future__ import annotations

import gzip
import math
import os
import re
import secrets
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from datetime import UTC, datetime
from decimal import MAX_PREC, Decimal, InvalidOperation, localcontext
from pathlib import Path
from typing import Any

from seceng_common.genai import RecordedModelCalls, model_call_parent
from seceng_common.json_codec import dumps, float_range
from seceng_common.scrubber import Scrubber
from seceng_common.transcript.limits import cut_strings
from seceng_common.transcript.prefix import PrefixEncoder

_ENVELOPE = frozenset({"schema_version", "seq", "ts", "record_type"})
_RECORD_TYPES = frozenset(
    {"span_start", "span_end", "llm_call", "tool_result", "decision", "patch"}
)
_TEXT_SUMMARY = (
    "role",
    "model",
    "provider",
    "upstream_provider",
    "key_name",
    "generation_id",
    "error_class",
)
_TOKEN_FIELDS = ("input_tokens", "output_tokens", "cached_tokens", "reasoning_tokens")
#: Kept in the outcome's totals, but not in the call summaries VMP indexes: its
#: call index has no such column yet.
_PRIVATE_TOKEN_FIELDS = ("cache_write_tokens",)
_SAFE_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,199}\Z")


def _cost(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        text = str(value)
    except Exception:
        return None
    if len(text) > 100:
        return None
    try:
        number = Decimal(text)
    except InvalidOperation:
        return None
    # The reader's float bound above, VMP's exponent bound below.
    if not float_range(number) or number < 0 or number.adjusted() < -1000:
        return None
    return text


def _summary(payload: dict[str, Any], seq: int, timestamp: str) -> dict[str, Any]:
    result: dict[str, Any] = {"seq": seq, "ts": timestamp}
    for key in _TEXT_SUMMARY:
        value = payload.get(key)
        max_length = 100 if key in {"role", "provider", "upstream_provider", "key_name"} else 200
        result[key] = (
            value
            if isinstance(value, str)
            and len(value) <= max_length
            and _SAFE_IDENTIFIER.fullmatch(value)
            else None
        )
    for key in (*_TOKEN_FIELDS, *_PRIVATE_TOKEN_FIELDS, "attempt"):
        value = payload.get(key)
        maximum = 2**31 - 1 if key == "attempt" else 2**63 - 1
        result[key] = value if type(value) is int and 0 <= value <= maximum else None
    result["reported_cost_usd"] = _cost(payload.get("cost_usd"))
    latency = payload.get("latency_seconds")
    try:
        if isinstance(latency, Decimal):
            latency = float(latency)
        result["latency_seconds"] = (
            latency
            if isinstance(latency, (int, float))
            and not isinstance(latency, bool)
            and math.isfinite(latency)
            and latency >= 0
            else None
        )
    except (OverflowError, ValueError):
        result["latency_seconds"] = None
    return result


def _usage_totals(summaries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sum recorded usage by model and role; missing bills are not zeroes."""
    groups: dict[tuple[str | None, str | None], dict[str, Any]] = {}
    with localcontext() as context:
        # Billed decimals have already been bounded and validated by _cost.
        # Addition must not round their tails to the ambient Decimal precision.
        context.prec = MAX_PREC
        for call in summaries:
            key = (call["model"], call["role"])
            if key not in groups:
                groups[key] = {
                    "model": key[0],
                    "role": key[1],
                    "calls": 0,
                    "calls_without_cost": 0,
                    "reported_cost_usd": None,
                    **dict.fromkeys((*_TOKEN_FIELDS, *_PRIVATE_TOKEN_FIELDS)),
                }
            total = groups[key]
            total["calls"] += 1
            for field in (*_TOKEN_FIELDS, *_PRIVATE_TOKEN_FIELDS):
                if call[field] is not None:
                    total[field] = (total[field] or 0) + call[field]
            bill = call["reported_cost_usd"]
            if bill is None:
                total["calls_without_cost"] += 1
            else:
                prior = total["reported_cost_usd"] or Decimal(0)
                total["reported_cost_usd"] = prior + Decimal(bill)
    return list(groups.values())


class _LimitReached(Exception):
    pass


class _WriteFailed(Exception):
    """The file itself failed, so nothing written after this can be published."""


class TranscriptWriter:
    """Write redacted gzip JSONL under a lock; failures are counted, not raised.

    A record that cannot be scrubbed, cut or serialised is dropped and counted;
    only a failure to create or write the file makes the transcript unpublishable.
    The cap is measured on uncompressed JSONL.
    """

    def __init__(
        self,
        path: Path,
        scrubber: Scrubber,
        identifiers: dict[str, Any],
        meta: dict[str, Any],
        *,
        meta_type: str = "step_meta",
        max_bytes: int = 256 * 1024 * 1024,
        max_string_bytes: int = 4 * 1024 * 1024,
        tracing: Any = None,
        traceparent: str | None = None,
        started_at: datetime | None = None,
    ) -> None:
        self._path, self._scrubber = path, scrubber
        # Resolved once: the parent is fsynced after the last record, and a
        # symlinked parent must not then refuse a transcript that was written.
        self._directory = Path(os.path.realpath(path.parent))
        self._tracing = tracing
        self._model_calls = RecordedModelCalls.configured(traceparent or model_call_parent())
        self._prefix = PrefixEncoder(scrubber, cut=self._cut)
        self._current_span: ContextVar[str | None] = ContextVar("transcript_span", default=None)
        self._lock = threading.RLock()
        self._file: Any = None
        self._raw_file: Any = None
        self._next_seq = 0
        self._record_seq = -1
        self._started_at = time.monotonic()
        self._written_bytes = 0
        self._closed = False
        self._failed = False
        self._truncated = False
        self._journal_accounted = False
        self._max_bytes, self._max_string_bytes = max_bytes, max_string_bytes
        self._identifiers: dict[str, Any] = {}
        self._summaries: list[dict[str, Any]] = []
        self._counts = {
            "records_written": 0,
            "records_dropped": 0,
            "llm_calls": 0,
            "tool_calls": 0,
            "calls_without_cost": 0,
            "strings_cut": 0,
            "truncated": False,
        }
        try:
            if (
                max_bytes <= 0
                or max_string_bytes <= 0
                or meta_type not in ("step_meta", "verdict_meta")
            ):
                raise ValueError("invalid writer configuration")
            self._identifiers = self._cut(self._scrubber.value(identifiers))
            if _ENVELOPE.intersection(self._identifiers):
                raise ValueError("identifiers overlap the transcript envelope")
            self._identifiers.setdefault("otel.trace_id", None)
            if started_at is not None:
                self._started_at -= max(0.0, (datetime.now(UTC) - started_at).total_seconds())
            self._append(meta_type, meta, timestamp=started_at)
        except Exception:
            self._failed = True
            self._counts["records_dropped"] += 1

    def _cut(self, value: Any) -> Any:
        clean, cut = cut_strings(value, self._max_string_bytes)
        self._counts["strings_cut"] += cut
        return clean

    def _allocate(self) -> int:
        seq = self._next_seq
        self._next_seq += 1
        return seq

    def _line(self, record: dict[str, Any], *, limit: bool) -> None:
        # Serialising and encoding can still refuse this record; nothing is written yet.
        data = (dumps(record) + "\n").encode("utf-8")
        size = len(data)
        if limit and self._written_bytes + size > self._max_bytes:
            if record["record_type"] in ("step_meta", "verdict_meta"):
                raise ValueError("metadata exceeds the transcript cap")
            self._truncated = True
            self._counts["truncated"] = True
            # Its own seq: the dropped record's seq names nothing in the file.
            self._line(self._envelope("truncated", self._allocate()), limit=False)
            raise _LimitReached
        try:
            if self._file is None:
                # Transcripts include model content. Create privately and refuse an
                # existing path, including a symlink; never truncate another file.
                fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    self._raw_file = os.fdopen(fd, "wb")
                except Exception:
                    os.close(fd)
                    raise
                self._file = gzip.GzipFile(fileobj=self._raw_file, mode="wb")
            self._file.write(data)
        except Exception as exc:
            raise _WriteFailed from exc
        self._written_bytes += size
        self._counts["records_written"] += 1

    def _envelope(self, kind: str, seq: int, timestamp: datetime | None = None) -> dict[str, Any]:
        return {
            **self._identifiers,
            "schema_version": "vmp.transcript.v1",
            "seq": seq,
            "ts": (timestamp or datetime.now(UTC)).astimezone(UTC).isoformat(),
            "record_type": kind,
        }

    def _append(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        limit: bool = True,
        timestamp: datetime | None = None,
    ) -> int:
        seq = self._record_seq = self._allocate()
        history = None
        if kind == "llm_call":
            # The prefix encoder scrubs the history itself, keyed by the raw name.
            history = payload["conversation"], payload["messages"]
            payload = {k: v for k, v in payload.items() if k not in ("conversation", "messages")}
        clean = self._cut(self._scrubber.value(payload))
        if _ENVELOPE.intersection(clean) or set(clean).intersection(self._identifiers):
            raise ValueError("payload overlaps transcript envelope")
        if history is not None:
            name, messages = history
            recorded_at = ""

            def persist(encoded: dict[str, Any]) -> None:
                nonlocal recorded_at
                envelope = self._envelope(kind, seq, timestamp)
                self._line({**clean, **encoded, **envelope}, limit=limit)
                recorded_at = envelope["ts"]

            self._prefix.encode(name, seq, messages, persist)
            summary = _summary(clean, seq, recorded_at)
            self._summaries.append(summary)
            if self._model_calls is not None:
                with suppress(Exception):
                    self._model_calls.append(clean, summary)
        else:
            self._line({**clean, **self._envelope(kind, seq, timestamp)}, limit=limit)
        return seq

    def emit(
        self, kind: str, payload: dict[str, Any], *, timestamp: datetime | None = None
    ) -> int | None:
        """Append a record with its current span and optional observation time.

        An explicit parent wins. Context is local to the calling task or
        thread, so asynchronous recorders must capture and supply a parent
        explicitly when they hand work to another thread.
        """
        with self._lock:
            if self._closed:
                return None
            if not isinstance(kind, str) or not isinstance(payload, dict):
                self._counts["records_dropped"] += 1
                return None
            try:
                if timestamp is not None and (
                    not isinstance(timestamp, datetime) or timestamp.utcoffset() is None
                ):
                    raise ValueError
            except Exception:
                self._counts["records_dropped"] += 1
                return None
            if kind in {"llm_call", "tool_result", "decision", "patch"}:
                parent = self._current_span.get()
                if parent is not None and "parent_span_id" not in payload:
                    payload = {**payload, "parent_span_id": parent}
            if kind == "llm_call":
                self._counts["llm_calls"] += 1
                if _cost(payload.get("cost_usd")) is None:
                    self._counts["calls_without_cost"] += 1
            elif kind == "tool_result":
                self._counts["tool_calls"] += 1
            if self._failed or self._truncated:
                if kind == "llm_call":
                    self._summarize_unwritten(payload, self._allocate(), timestamp)
                self._counts["records_dropped"] += 1
                return None
            if kind not in _RECORD_TYPES:
                self._counts["records_dropped"] += 1
                return None
            try:
                return self._append(kind, payload, timestamp=timestamp)
            except _WriteFailed:
                self._failed = True
                self._counts["records_dropped"] += 1
            except Exception:
                # Scrubbing, cutting or serialising this record failed (deep
                # nesting, a value whose str() raises, a number out of range):
                # only this record is lost.
                self._counts["records_dropped"] += 1
            if kind == "llm_call":
                self._summarize_unwritten(payload, self._record_seq, timestamp)
            return None

    def _summarize_unwritten(
        self, payload: dict[str, Any], seq: int, timestamp: datetime | None = None
    ) -> None:
        """Keep usage for a dropped call without claiming its content was written.

        Sequence numbers for dropped calls never identify an ``llm_call`` in
        the transcript, so a reader can distinguish them from persisted records.
        Only summary fields pass through the scrubber; prompts and responses are
        neither retained nor inspected after truncation.
        """
        try:
            keys = (
                *_TEXT_SUMMARY,
                *_TOKEN_FIELDS,
                *_PRIVATE_TOKEN_FIELDS,
                "attempt",
                "cost_usd",
                "latency_seconds",
            )
            clean = self._scrubber.value({key: payload[key] for key in keys if key in payload})
            observed_at = (timestamp or datetime.now(UTC)).astimezone(UTC).isoformat()
            self._summaries.append(_summary(clean, seq, observed_at))
        except Exception:
            # A malformed observation must never affect the underlying model call.
            pass

    @contextmanager
    def _trace_span(self, name: str, attributes: dict[str, Any]) -> Iterator[None]:
        """Keep tracing failures separate from the operation being observed."""
        if self._tracing is None:
            yield
            return
        try:
            scope = self._tracing.span(name, attributes)
            scope.__enter__()
        except Exception:
            yield
            return
        try:
            yield
        except BaseException:
            with suppress(BaseException):
                scope.__exit__(*sys.exc_info())
            raise
        else:
            with suppress(Exception):
                scope.__exit__(None, None, None)

    @contextmanager
    def span(
        self, name: str, kind: str, attributes: dict[str, Any] | None = None
    ) -> Iterator[str | None]:
        """Record a nested sub-step without changing its result or exception.

        Context-local parents keep concurrent tasks and threads separate. If a
        start record cannot be persisted, no dangling end record is written.
        An optional tracing integration creates an independently filtered span.
        """
        with (
            self._trace_span(name, attributes or {}),
            self._transcript_span(name, kind, attributes) as span_id,
        ):
            yield span_id

    @contextmanager
    def _transcript_span(
        self, name: str, kind: str, attributes: dict[str, Any] | None
    ) -> Iterator[str | None]:
        try:
            span_id = secrets.token_hex(8)
            start = time.monotonic()
            written = self.emit(
                "span_start",
                {
                    "span_id": span_id,
                    "parent_span_id": self._current_span.get(),
                    "name": name,
                    "kind": kind,
                    "attributes": attributes or {},
                },
            )
        except Exception:
            written = None
            span_id = ""
            start = 0.0
        token = self._current_span.set(span_id) if written is not None else None
        error_class = None
        try:
            yield span_id if written is not None else None
        except BaseException as exc:
            error_class = type(exc).__name__
            raise
        finally:
            if token is not None:
                self._current_span.reset(token)
                with suppress(Exception):
                    self.emit(
                        "span_end",
                        {
                            "span_id": span_id,
                            "status": "error" if error_class else "ok",
                            "error_class": error_class,
                            "duration_seconds": max(0.0, time.monotonic() - start),
                        },
                    )

    def finish(self, status: str, error_class: str | None = None) -> bool:
        """Close without raising; return whether the transcript can be uploaded."""
        with self._lock:
            if self._closed:
                return not self._failed
            if not self._failed:
                try:
                    counters = {
                        **self._counts,
                        "records_written": self._counts["records_written"] + 1,
                    }
                    self._append(
                        "outcome",
                        {
                            "status": status,
                            "error_class": error_class,
                            "counters": counters,
                            "duration_seconds": max(0.0, time.monotonic() - self._started_at),
                            "usage": _usage_totals(self._summaries),
                        },
                        limit=False,
                    )
                except Exception:
                    self._failed = True
                    self._counts["records_dropped"] += 1
            if self._file is not None:
                try:
                    self._file.close()
                except Exception:
                    self._failed = True
                    self._counts["records_dropped"] += 1
            if self._raw_file is not None:
                try:
                    self._raw_file.flush()
                    os.fsync(self._raw_file.fileno())
                    directory_fd = os.open(
                        self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                    )
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                except Exception:
                    self._failed = True
                    self._counts["records_dropped"] += 1
                try:
                    self._raw_file.close()
                except Exception:
                    self._failed = True
                    self._counts["records_dropped"] += 1
            self._closed = True
            if self._model_calls is not None:
                with suppress(Exception):
                    self._model_calls.export(self._scrubber)
            return not self._failed

    def account_journal_losses(
        self, *, dropped: int, strings_cut: int, missing_calls: int = 0
    ) -> None:
        """Include upstream journal losses once, before writing the outcome.

        Journal records can be dropped or truncated before the writer sees
        them.  Keeping those counts in the outcome avoids presenting an
        incomplete transcript as complete.  The caller must first drain the
        journal so its counters cannot change afterward.
        """
        if (
            type(dropped) is not int
            or type(strings_cut) is not int
            or type(missing_calls) is not int
            or min(dropped, strings_cut, missing_calls) < 0
        ):
            raise ValueError("invalid journal counters")
        with self._lock:
            if self._closed or self._journal_accounted:
                raise ValueError("journal counters already accounted or transcript closed")
            self._counts["records_dropped"] += dropped
            self._counts["llm_calls"] += missing_calls
            self._counts["calls_without_cost"] += missing_calls
            self._counts["strings_cut"] += strings_cut
            self._journal_accounted = True

    def counters(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._counts)

    @property
    def closed(self) -> bool:
        """Whether the transcript has already been finalized."""
        with self._lock:
            return self._closed

    @property
    def path(self) -> Path:
        """The private output file created exclusively by this writer."""
        return self._path

    def call_summaries(self) -> list[dict[str, Any]]:
        """The content-free call index VMP accepts, one entry per recorded call."""
        with self._lock:
            return [
                {key: value for key, value in summary.items() if key not in _PRIVATE_TOKEN_FIELDS}
                for summary in self._summaries
            ]
