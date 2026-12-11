"""Canonical, scrubbed step inputs for transcript identity and replay."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from seceng_common.scrubber import Scrubber


def _validate_json(value: Any) -> None:
    """Refuse values that would be changed by an implicit JSON conversion."""
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float:
        if math.isfinite(value):
            return
        raise ValueError("non-finite input number")
    if type(value) is list:
        for item in value:
            _validate_json(item)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("input object key is not a string")
            _validate_json(item)
        return
    raise ValueError("input is not JSON")


def scrubbed_input_bytes(step_input: dict[str, Any], *, scrubber: Scrubber) -> bytes:
    """Serialize a complete scrubbed replay input to the canonical artifact bytes."""
    try:
        if type(step_input) is not dict or not isinstance(scrubber, Scrubber):
            raise ValueError("invalid step input")
        _validate_json(step_input)
        clean = scrubber.value(step_input)
        _validate_json(clean)
        encoded = json.dumps(
            clean, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
        return encoded
    except (TypeError, ValueError, OverflowError, UnicodeError, RecursionError):
        raise ValueError("invalid or unsafe step input") from None


def scrubbed_input_identity(
    step_input: dict[str, Any], *, scrubber: Scrubber
) -> tuple[dict[str, Any], str]:
    """Return a detached, scrubbed input and its canonical SHA-256 digest.

    The digest is over the scrubbed JSON, never over credential-bearing bytes.
    Objects use sorted keys, UTF-8 and compact JSON separators. Replay must use
    the returned value and supply credentials independently; it must not claim
    that redacted secrets are recoverable from the fingerprint.
    """
    encoded = scrubbed_input_bytes(step_input, scrubber=scrubber)
    return json.loads(encoded), hashlib.sha256(encoded).hexdigest()
