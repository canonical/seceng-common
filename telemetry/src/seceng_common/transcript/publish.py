"""Finish a chronological transcript before releasing its input spools."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from seceng_common.relay.merge import SpoolRecord
from seceng_common.transcript.writer import TranscriptWriter


@dataclass(frozen=True)
class PublishResult:
    """Content-free state of a best-effort transcript publication."""

    published: bool
    acknowledged: bool
    error: str | None
    counters: dict[str, Any]
    calls: list[dict[str, Any]]


class _Claim(Protocol):
    records: tuple[SpoolRecord, ...]

    def acknowledge(self) -> None: ...


def publish_claim(
    claim: _Claim,
    writer: TranscriptWriter,
    *,
    status: str,
    error_class: str | None,
    upload_and_register: Callable[[Path], bool],
) -> PublishResult:
    """Merge and publish while claim locks are held, acknowledging only on success.

    The caller supplies a fresh writer whose metadata precedes these records and
    must make its callback return true only after the object upload and artifact
    registration have both succeeded. Failure never deletes the spools. Spool
    acknowledgment can fail after successful publication, leaving recovery to
    retention; the result distinguishes that case from failed publication.
    """
    published = acknowledged = False
    error: str | None = None
    try:
        if writer.closed:
            raise ValueError("transcript already closed")
        for record in claim.records:
            writer.emit(record.record_type, record.payload, timestamp=record.timestamp)
        if not writer.finish(status, error_class):
            error = "transcript_write_failed"
        elif upload_and_register(writer.path) is not True:
            error = "transcript_publish_failed"
        else:
            published = True
            try:
                claim.acknowledge()
                acknowledged = True
            except Exception:
                error = "spool_acknowledgment_failed"
    except Exception:
        error = "transcript_publish_failed"
        with suppress(Exception):
            writer.finish(status, error_class)
    try:
        counters, calls = writer.counters(), writer.call_summaries()
    except Exception:
        counters, calls = {}, []
    return PublishResult(published, acknowledged, error, counters, calls)
