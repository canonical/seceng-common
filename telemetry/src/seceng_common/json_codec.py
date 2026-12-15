"""JSON serialization that retains exact decimal numeric values, and its strict reader."""

from __future__ import annotations

import json
import math
from decimal import Decimal, InvalidOperation
from typing import Any


def float_range(value: Decimal) -> bool:
    """Whether a decimal is finite and still finite as a float.

    The transcript reader refuses a number outside the float range, so the
    writer refuses the same numbers: one bound for both ends.
    """
    try:
        return value.is_finite() and math.isfinite(float(value))
    except (InvalidOperation, OverflowError, ValueError):
        return False


def dumps(value: Any) -> str:
    """Serialize JSON-compatible values without rounding Decimal into a float.

    Decimals are emitted as JSON numbers, not strings. Reject unsupported values
    and numbers the strict reader would refuse, so malformed telemetry is dropped
    by its caller.
    """
    if type(value) is Decimal:
        if not float_range(value):
            raise ValueError("decimal outside the JSON float range")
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


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """An object hook that refuses a repeated key instead of keeping the last one."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_constant(_value: str) -> None:
    """Refuse NaN and Infinity."""
    raise ValueError("non-finite JSON number")


def decimal_number(value: str) -> Decimal:
    """Parse a JSON fraction exactly; refuse non-finite values."""
    try:
        number = Decimal(value)
    except InvalidOperation:
        raise ValueError("invalid JSON number") from None
    if not number.is_finite():
        raise ValueError("non-finite JSON number")
    return number


def float_range_number(value: str) -> Decimal:
    """Parse a JSON fraction exactly; refuse one outside the float range."""
    number = decimal_number(value)
    if not float_range(number):
        raise ValueError("non-finite JSON number")
    return number


def loads(data: str | bytes, *, float_bounded: bool = False) -> Any:
    """Parse strictly: no duplicate keys, no NaN or Infinity, fractions as Decimal."""
    return json.loads(
        data,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
        parse_float=float_range_number if float_bounded else decimal_number,
    )
