"""Local prototype for reading and validating a gzip transcript."""

from __future__ import annotations

import gzip
import json
import math
import sys
from collections.abc import Iterator
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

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


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON number")


def _finite_float(value: str) -> Decimal:
    try:
        number = Decimal(value)
        finite = number.is_finite() and math.isfinite(float(number))
    except (InvalidOperation, OverflowError):
        raise ValueError("invalid JSON number") from None
    if not finite:
        raise ValueError("non-finite JSON number")
    return number


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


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
    precision. The caller supplies the decompression limit; object-store and
    JSON response serialization are pending.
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
            record = json.loads(
                line,
                parse_constant=_reject_constant,
                parse_float=_finite_float,
                object_pairs_hook=_unique_object,
            )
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
