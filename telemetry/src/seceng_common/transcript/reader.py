"""Read and validate a gzip vmp.transcript.v1 file."""

from __future__ import annotations

import gzip
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from seceng_common import json_codec
from seceng_common.transcript.prefix import PrefixDecoder

_TYPES = frozenset(
    {
        "step_meta",
        "verdict_meta",
        "span_start",
        "span_end",
        "llm_call",
        "tool_result",
        "decision",
        "patch",
        "truncated",
        "outcome",
    }
)


def _lines(path: Path, limit: int) -> Iterator[str]:
    try:
        with gzip.open(path, "rb") as source:
            consumed = 0
            while True:
                remaining = limit - consumed
                line = source.readline(remaining + 1)
                if not line:
                    break
                if len(line) > remaining:
                    raise ValueError("transcript exceeds decompression limit")
                consumed += len(line)
                yield line.decode("utf-8")
    except (OSError, EOFError, UnicodeError):
        raise ValueError("unreadable transcript") from None


def read_transcript(path: Path, *, max_uncompressed_bytes: int) -> Iterator[dict[str, Any]]:
    """Yield validated records, reconstructing each model-call request history.

    Floating-point JSON numbers are returned as Decimal to preserve their wire
    precision. The caller supplies the decompression limit.

    Records are yielded as they are read, so a missing outcome, a corrupt tail or
    a bad prefix raises only after earlier records were yielded. A caller that
    commits what it reads must buffer, or use :func:`load_transcript`.
    """
    decoder = PrefixDecoder()
    if (
        type(max_uncompressed_bytes) is not int
        or max_uncompressed_bytes <= 0
        or max_uncompressed_bytes >= sys.maxsize
    ):
        raise ValueError("invalid decompression limit")
    last_seq = -1
    truncated = False
    finished = False
    for count, line in enumerate(_lines(path, max_uncompressed_bytes)):
        try:
            record = json_codec.loads(line, float_bounded=True)
        except (ValueError, TypeError, RecursionError):
            raise ValueError("invalid transcript JSON") from None
        if not isinstance(record, dict):
            raise ValueError("transcript record is not an object")
        kind, seq = record.get("record_type"), record.get("seq")
        if (
            record.get("schema_version") != "vmp.transcript.v1"
            or not isinstance(kind, str)
            or kind not in _TYPES
            or type(seq) is not int
            or seq <= last_seq
            or not isinstance(record.get("ts"), str)
            or "otel.trace_id" not in record
        ):
            raise ValueError("invalid transcript envelope")
        if finished:
            raise ValueError("record after transcript outcome")
        if count == 0 and kind not in ("step_meta", "verdict_meta"):
            raise ValueError("missing initial transcript metadata")
        if count > 0 and kind in ("step_meta", "verdict_meta"):
            raise ValueError("duplicate transcript metadata")
        if truncated and kind != "outcome":
            raise ValueError("record after transcript truncation")
        if kind == "llm_call":
            try:
                record["messages"] = decoder.decode(record)
            except (ValueError, TypeError, RecursionError):
                raise ValueError("invalid call prefix") from None
        truncated = truncated or kind == "truncated"
        finished = kind == "outcome"
        last_seq = seq
        yield record
    if not finished:
        raise ValueError("transcript has no outcome")


def load_transcript(path: Path, *, max_uncompressed_bytes: int) -> list[dict[str, Any]]:
    """Validate the whole transcript first, then return its records.

    Nothing is returned for a transcript that fails anywhere, so a caller that
    writes rows from the records never commits part of one.
    """
    return list(read_transcript(path, max_uncompressed_bytes=max_uncompressed_bytes))
