"""Best-effort activity recording for workers that merge host and sandbox calls."""

from __future__ import annotations

import heapq
import logging
import os
import re
import signal
import tempfile
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from types import FrameType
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
_SPAN_KINDS = frozenset({"AGENT", "TOOL", "CHAIN"})
_ERROR_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.]{0,99}\Z")
logger = logging.getLogger(__name__)


@contextmanager
def sigterm_raises() -> Iterator[None]:
    """Turn SIGTERM into ``SystemExit`` in the main thread for this scope.

    A worker that runs a step outside Temporal (a CLI or a demo server) wraps the
    step in this, so ``finish`` in its ``finally`` still runs when systemd stops
    the unit. Under Temporal, stop the worker with ``Worker.shutdown()`` from the
    signal handler instead: it cancels running activities, which reach their
    ``finally`` the same way.
    """

    def stop(_signum: int, _frame: FrameType | None) -> None:
        raise SystemExit(128 + signal.SIGTERM)

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _error_name(exc: BaseException) -> str:
    name = type(exc).__name__
    return name if _ERROR_NAME.fullmatch(name) else "Other"


class StepRecording:
    """Stage private records, then upload one ordered gzip in the activity's finally.

    Registration and forwarding are independent of this object. If the private
    worker disk is unavailable, an attributed sandbox can still use its listener.
    Neither a step token nor an object-store credential is persisted for recovery.
    ``finish`` must run on cancellation too; see :func:`sigterm_raises`.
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
                prefix_histories=True,
            )
            self._journal = StepJournal(
                # A burst of hundreds of tool results is queued whole (64 MiB of records).
                AsyncRelaySpool(spool, max_record_bytes=_LINE_LIMIT),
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
    def span(self, name: str, attributes: dict[str, Any], *, kind: str = "AGENT") -> Iterator[str]:
        """Record a nested span; records emitted inside it take it as their parent.

        The parent is the span open in this task or thread, so concurrent
        candidates keep separate trees.
        """
        if kind not in _SPAN_KINDS:
            raise ValueError("invalid span kind")
        span = uuid.uuid4().hex[-16:]
        start = monotonic()
        parent = self._journal.current_span() if self._journal is not None else None
        opened = self.emit(
            "span_start",
            {
                "name": name,
                "kind": kind,
                "span_id": span,
                "parent_span_id": parent,
                "attributes": attributes,
            },
        )
        error = None
        try:
            if opened and self._journal is not None:
                with self._journal.span_scope(span):
                    yield span
            else:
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

    def _fallback_counters(self, known_calls: int) -> dict[str, Any]:
        """Counters VMP accepts when no transcript writer was ever created."""
        with self._lock:
            dropped = self._drops
        return {
            "records_written": 0,
            "records_dropped": dropped + known_calls,
            "llm_calls": known_calls,
            "tool_calls": 0,
            "calls_without_cost": known_calls,
            "strings_cut": 0,
            "truncated": False,
        }

    def finish(
        self, status: str, upload: Callable[[Path], str], error_class: str | None = None
    ) -> dict[str, Any]:
        """Return fields safe to add to VMP's usage block, even after an upload failure.

        ``transcript_counters`` is always present, so VMP can tell calls that were
        lost from no calls at all. When nothing was published, ``transcript_error``
        names the failure class and a fixed warning is logged; ``calls`` is sent
        only with a registered artifact, which VMP requires for a call index.

        The step's journal is drained in full first, however long its writer
        takes: a burst of records is never cut short by a deadline. A journal
        or sandbox spool that still cannot be merged whole (its writer died,
        its spool failed, or the relay could not drain it) contributes its
        durable prefix, every record it lost is counted, and the transcript is
        published with ``transcript_error`` set, never as a clean success.
        """
        with self._lock:
            if self._finished:
                return self.usage
            self._finished = True
            boxes = dict(self._sandboxes)
            still_open = len(self._open)
        writer: TranscriptWriter | None = None
        claims: list[SpoolClaim] = []
        published = False
        try:
            if self._tmp is None or self._journal is None:
                raise OSError("recording unavailable")
            root = Path(self._tmp.name)
            # No deadline: local writes only, about 13 s for a full 64 MiB queue.
            drained = self._journal.close(None)
            losses = self._journal.counters()
            dropped = self._drops + losses["refused"]
            incomplete: str | None = None
            writer = TranscriptWriter(
                root / "transcript.jsonl.gz",
                self.scrubber,
                self.identifiers,
                self.meta,
                traceparent=self.traceparent,
                started_at=self.started,
            )
            with ExitStack() as stack:
                remaining = _LIMIT

                def claim(
                    directory: Path, name: str, *, local: bool = False, whole: bool = True
                ) -> tuple[int, int]:
                    """Claim a spool, or only its durable prefix; return its records and calls."""
                    nonlocal remaining
                    item = stack.enter_context(
                        claim_spools(
                            directory,
                            self.step_uid,
                            [name],
                            max_total_bytes=remaining,
                            max_record_bytes=_LINE_LIMIT,
                            record_types=JOURNAL_RECORD_TYPES if local else frozenset({"llm_call"}),
                            durable_prefix=not whole,
                        )
                    )
                    remaining -= item.size_bytes
                    claims.append(item)
                    calls = sum(r.record_type == "llm_call" for r in item.records)
                    return len(item.records), calls

                local_records = local_calls = 0
                try:
                    local_records, local_calls = claim(
                        root, "agent.jsonl", local=True, whole=drained
                    )
                except Exception:
                    drained = False
                if not drained:
                    incomplete = "JournalIncomplete"
                # Accepted records the merged file does not hold: queued when its writer
                # died, failed in it, or lost with its spool. Refused ones are counted above.
                dropped += max(0, losses["accepted"] - local_records)
                unmerged = max(0, losses["llm_calls_submitted"] - local_calls)
                lost_calls = losses["llm_calls_refused"] + unmerged
                # The calls of a sandbox still open cannot be counted; at least one is unknown.
                # Unmerged local calls are already dropped records: counted once, as calls too.
                unrecorded = still_open
                lost_calls += still_open
                for name, capture in boxes.items():
                    whole = capture is not None and capture.drained and capture.spool_usable
                    recorded = 0
                    if self.relay_root is not None:
                        # Not drained: what the relay wrote before it cut, once it closed the
                        # spool behind it. The records it had not written by then, and those of
                        # calls still running, go to a late spool, never merged: this transcript
                        # is published while it is still written.
                        try:
                            recorded = claim(self.relay_root, name + ".jsonl", whole=whole)[1]
                        except Exception:
                            whole = False
                    if not whole:
                        incomplete = incomplete or "RelaySpoolIncomplete"
                    if capture is None:
                        # The relay gave no count: at least one record and call are unknown.
                        dropped += 1
                        lost_calls += 1
                        continue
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
                if not written:
                    raise OSError("transcript could not be written")
                artifact = str(uuid.UUID(upload(writer.path)))
                self.usage.update(transcript_artifact_id=artifact, calls=writer.call_summaries())
                published = True
                if incomplete is not None:
                    # Published, but not whole: VMP must not read it as a clean success.
                    self.usage["transcript_error"] = incomplete
                    logger.warning(
                        "Step transcript was published incomplete",
                        extra={"error.class": incomplete},
                    )
                try:
                    for item in claims:
                        item.acknowledge()
                except Exception as exc:
                    # Published: the spools stay for retention to sweep and count.
                    logger.warning(
                        "Step transcript spools were not released",
                        extra={"error.class": _error_name(exc)},
                    )
        except Exception as exc:
            if not published:
                if "transcript_counters" not in self.usage:
                    self.usage["transcript_counters"] = (
                        writer.counters()
                        if writer is not None
                        else self._fallback_counters(
                            sum(c.observed for c in boxes.values() if c is not None) + still_open
                        )
                    )
                self.usage["transcript_error"] = _error_name(exc)
                logger.warning(
                    "Step transcript was not published", extra={"error.class": _error_name(exc)}
                )
        finally:
            ok = int("transcript_artifact_id" in self.usage)
            exports.observe("transcript", ok, 1 - ok)
            if self._tmp:
                with suppress(Exception):
                    self._tmp.cleanup()
        return self.usage
