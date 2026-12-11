"""Validate the content-free W3C trace context forwarded between services."""

from __future__ import annotations

import re
from typing import Any

_TRACEPARENT = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})\Z")
_SPAN_ID = re.compile(r"(?!0{16})[0-9a-f]{16}\Z")


def valid_span_id(value: Any) -> bool:
    """Whether a value is a nonzero, lowercase 16-digit hex span ID."""
    return isinstance(value, str) and _SPAN_ID.fullmatch(value) is not None


def valid_traceparent(value: Any) -> str | None:
    """Return valid version-00 context, ignoring malformed or unsafe input."""
    if not isinstance(value, str):
        return None
    match = _TRACEPARENT.fullmatch(value)
    if not match or not int(match.group(1), 16) or not int(match.group(2), 16):
        return None
    return value


def current_traceparent() -> str | None:
    """Read only the active span IDs and flags; tracing is an optional dependency."""
    try:
        from opentelemetry import trace

        parent = trace.get_current_span().get_span_context()
        if parent.is_valid:
            return f"00-{parent.trace_id:032x}-{parent.span_id:016x}-{int(parent.trace_flags):02x}"
    except Exception:
        pass
    return None
