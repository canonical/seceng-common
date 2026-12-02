"""JSON serialization that retains exact decimal numeric values."""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Any


def dumps(value: Any) -> str:
    """Serialize JSON-compatible values without rounding Decimal into a float.

    Decimals are emitted as JSON numbers, not strings. Reject unsupported values
    and non-finite numbers so malformed telemetry is dropped by its caller.
    """
    if type(value) is Decimal:
        if not value.is_finite():
            raise ValueError("non-finite decimal")
        return str(value)
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("JSON object keys must be strings")
        return "{" + ",".join(f"{dumps(key)}:{dumps(item)}" for key, item in value.items()) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(dumps(item) for item in value) + "]"
    if value is None or type(value) in (str, bool, int, float):
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    raise TypeError("unsupported JSON value")
