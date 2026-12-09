"""Cut long strings in a record after scrubbing, keeping a digest of what was cut."""

from __future__ import annotations

import hashlib
from typing import Any


def cut_strings(value: Any, max_string_bytes: int) -> tuple[Any, int]:
    """Return the value with each long string cut, and how many strings were cut.

    A cut string becomes ``{"text", "sha256", "original_bytes"}``. Callers scrub
    first, so the digest is never of an unredacted credential. Dictionary keys are
    never cut: one longer than the limit (and 256 bytes) is refused.
    """
    count = 0

    def cut(item: Any) -> Any:
        nonlocal count
        if isinstance(item, str):
            data = item.encode("utf-8")
            if len(data) <= max_string_bytes:
                return item
            count += 1
            return {
                "text": data[:max_string_bytes].decode("utf-8", errors="ignore"),
                "sha256": hashlib.sha256(data).hexdigest(),
                "original_bytes": len(data),
            }
        if isinstance(item, list):
            return [cut(element) for element in item]
        if isinstance(item, dict):
            # Allow the fixed schema keys even when tests use a tiny value cap.
            if any(len(key.encode("utf-8")) > max(max_string_bytes, 256) for key in item):
                raise ValueError("oversize dictionary key")
            return {key: cut(element) for key, element in item.items()}
        return item

    return cut(value), count
