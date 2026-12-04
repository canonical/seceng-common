"""Best-effort activity recording for workers that merge host and sandbox calls."""

from __future__ import annotations

import heapq
import os
import tempfile
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import Any

from seceng_common.export_metrics import exports
from seceng_common.genai import model_call_parent
from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.merge import JOURNAL_RECORD_TYPES, SpoolClaim, claim_spools
from seceng_common.relay.result import CaptureResult
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber
from seceng_common.trace_context import valid_traceparent
from seceng_common.transcript.input_identity import scrubbed_input_identity
from seceng_common.transcript.journal import StepJournal
from seceng_common.transcript.writer import TranscriptWriter

_LIMIT = 256 * 1024 * 1024
_LINE_LIMIT = 32 * 1024 * 1024


class StepRecording:
    """Stage private records, then upload one ordered gzip in the activity's finally.

    Registration and forwarding are independent of this object. If the private
    worker disk is unavailable, an attributed sandbox can still use its listener.
    Neither a step token nor an object-store credential is persisted for recovery.
    """

    def __init__(
        self,
        step_uid: str,
        stage: str,
        *,
        secrets: list[str],
        meta: dict[str, Any],
        traceparent: str | None = None,
        relay_root: Path | None = None,
    ) -> None:
        self.step_uid = step_uid
        self.started = datetime.now(UTC)
        self.meta = meta
        self.traceparent = model_call_parent() or valid_traceparent(traceparent)
        self.identifiers: dict[str, Any] = {
            "vmp.schema_version": "1",
            "vmp.step_uid": step_uid,
            "vmp.stage": stage,
            "vmp.pipeline": "patching",
        }
        if self.traceparent:
            self.identifiers["otel.trace_id"] = self.traceparent.split("-")[1]
        if (env := os.getenv("VMP_ENV")) in {"prod", "staging"}:
            self.identifiers["vmp.env"] = env
        self.scrubber = Scrubber(secrets)
        self.relay_root = relay_root
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self._journal: StepJournal | None = None
        self._sandboxes: dict[str, CaptureResult | None] = {}
        self._open: set[str] = set()
        self._lock = threading.Lock()
        self._drops = 0
        self._finished = False
        self.usage: dict[str, Any] = {}
        try:
            if str(uuid.UUID(step_uid)) != step_uid:
                raise ValueError("invalid step identifier")
            self._tmp = tempfile.TemporaryDirectory(prefix="step-recording-")
            directory = Path(self._tmp.name) / step_uid
            directory.mkdir(mode=0o700)
            spool = RelaySpool(
                directory / "agent.jsonl",
                self.scrubber,
                max_record_bytes=_LINE_LIMIT,
                max_total_bytes=_LIMIT,
            )
            self._journal = StepJournal(
                AsyncRelaySpool(spool, queue_size=8, max_record_bytes=_LINE_LIMIT),
                self.scrubber,
                max_string_bytes=4 * 1024 * 1024,
            )
        except Exception:
            self._drops += 1

    def input(self, envelope: Mapping[str, Any]) -> None:
        try:
            for source, dest in (
                ("job_id", "job_id"),
                ("run_id", "run_id"),
                ("run_number", "run_number"),
                ("attempt_number", "attempt"),
                ("occurrence", "occurrence"),
                ("wave_id", "wave_id"),
                ("layer_index", "layer_index"),
            ):
                if envelope.get(source) is not None:
                    self.identifiers[f"vmp.{dest}"] = envelope[source]
            _, digest = scrubbed_input_identity(envelope["input"], scrubber=self.scrubber)
            self.meta["input_sha256"] = digest
        except Exception:
            self.dropped()

    def emit(
        self, kind: str, payload: dict[str, Any], *, timestamp: datetime | None = None
    ) -> bool:
        if self._journal is None:
            self.dropped()
            return False
        return self._journal.emit(kind, payload, timestamp=timestamp)

    def dropped(self, count: int = 1) -> None:
        with self._lock:
            self._drops += count

    def relay_opened(self, sandbox: str) -> None:
        """Record a registered sandbox, so finishing before it closes reports lost calls."""
        with self._lock:
            if sandbox not in self._sandboxes:
                self._open.add(sandbox)

    def relay_closed(self, sandbox: str, result: CaptureResult | None) -> None:
        with self._lock:
            self._open.discard(sandbox)
            self._sandboxes[sandbox] = result

    @contextmanager
    def span(self, name: str, attributes: dict[str, Any]) -> Iterator[str]:
        span = uuid.uuid4().hex[-16:]
        start = monotonic()
        self.emit(
            "span_start", {"name": name, "kind": "AGENT", "span_id": span, "attributes": attributes}
        )
        error = None
        try:
            yield span
        except BaseException as exc:
            error = type(exc).__name__
            raise
        finally:
            self.emit(
                "span_end",
                {
                    "span_id": span,
                    "status": "error" if error else "ok",
                    "error_class": error,
                    "duration_seconds": monotonic() - start,
                },
            )

    def finish(
        self, status: str, upload: Callable[[Path], str], error_class: str | None = None
    ) -> dict[str, Any]:
        """Return fields safe to add to VMP's usage block, even after an upload failure."""
        with self._lock:
            if self._finished:
                return self.usage
            self._finished = True
            boxes = dict(self._sandboxes)
            still_open = len(self._open)
        try:
            if self._tmp is None or self._journal is None:
                raise OSError("recording unavailable")
            root = Path(self._tmp.name)
            drained = self._journal.close(2.0)
            losses = self._journal.counters()
            dropped = self._drops + losses["dropped"] + int(not drained)
            writer = TranscriptWriter(
                root / "transcript.jsonl.gz",
                self.scrubber,
                self.identifiers,
                self.meta,
                traceparent=self.traceparent,
                started_at=self.started,
            )
            with ExitStack() as stack:
                claims: list[SpoolClaim] = []
                remaining = _LIMIT

                def claim(directory: Path, name: str, *, local: bool = False) -> int:
                    """Claim a spool; return how many model calls it holds."""
                    nonlocal remaining
                    item = stack.enter_context(
                        claim_spools(
                            directory,
                            self.step_uid,
                            [name],
                            max_total_bytes=remaining,
                            max_record_bytes=_LINE_LIMIT,
                            record_types=JOURNAL_RECORD_TYPES if local else frozenset({"llm_call"}),
                        )
                    )
                    remaining -= item.size_bytes
                    claims.append(item)
                    return sum(r.record_type == "llm_call" for r in item.records)

                local_calls = 0
                if drained:
                    try:
                        local_calls = claim(root, "agent.jsonl", local=True)
                    except Exception:
                        dropped += 1
                # Refused local calls are already in ``dropped``; queued ones that never
                # reached the merged file are not. Either keeps the call index incomplete.
                unmerged = max(0, losses["llm_calls_submitted"] - local_calls)
                lost_calls = losses["llm_calls_refused"] + unmerged
                # The calls of a sandbox still open cannot be counted; at least one is unknown.
                unrecorded = unmerged + still_open
                lost_calls += still_open
                for name, capture in boxes.items():
                    if capture is None:
                        dropped += 1
                        continue
                    recorded = 0
                    if self.relay_root is not None and capture.drained and capture.spool_usable:
                        with suppress(Exception):
                            recorded = claim(self.relay_root, name + ".jsonl")
                    unrecorded += max(0, capture.observed - recorded)
                    lost_calls += max(0, capture.observed - recorded)
                writer.account_journal_losses(
                    dropped=dropped + unrecorded,
                    strings_cut=losses["strings_cut"],
                    missing_calls=lost_calls,
                )
                for record in heapq.merge(*(c.records for c in claims), key=lambda r: r.timestamp):
                    writer.emit(record.record_type, record.payload, timestamp=record.timestamp)
                written = writer.finish(status, error_class)
                self.usage = {"transcript_counters": writer.counters()}
                if written:
                    artifact = str(uuid.UUID(upload(writer.path)))
                    self.usage.update(
                        transcript_artifact_id=artifact, calls=writer.call_summaries()
                    )
                    for item in claims:
                        item.acknowledge()
        except Exception:
            pass
        finally:
            ok = int("transcript_artifact_id" in self.usage)
            exports.observe("transcript", ok, 1 - ok)
            if self._tmp:
                with suppress(Exception):
                    self._tmp.cleanup()
        return self.usage
