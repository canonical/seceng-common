"""Bounded, observational SSE parsing for the local relay experiment."""

from __future__ import annotations

import json
from decimal import Decimal, InvalidOperation
from typing import Any


def _number(value: str) -> Decimal:
    try:
        result = Decimal(value)
    except InvalidOperation:
        raise ValueError("invalid number") from None
    if not result.is_finite():
        raise ValueError("invalid number")
    return result


def _constant(_value: str) -> None:
    raise ValueError("invalid number")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


class SSEObserver:
    """Observe response bytes without controlling or altering their forwarding.

    JSON data events are returned in order, preserving decimal precision. This
    is not yet a response assembler or a complete relay implementation.
    """

    def __init__(self, *, max_event_bytes: int, max_total_bytes: int) -> None:
        self._max_event_bytes = max_event_bytes
        self._max_total_bytes = max_total_bytes
        self._line = bytearray()
        self._data: list[str] = []
        self._event_bytes = 0
        self._total_bytes = 0
        self._skip_lf = False
        self.failed = (
            type(max_event_bytes) is not int
            or type(max_total_bytes) is not int
            or max_event_bytes <= 0
            or max_total_bytes <= 0
        )
        self.done = False

    def feed(self, piece: bytes) -> list[dict[str, Any]]:
        """Return complete data events; malformed observation never raises."""
        if self.failed or self.done:
            return []
        events: list[dict[str, Any]] = []
        try:
            if not isinstance(piece, bytes):
                raise ValueError("invalid piece")
            for byte in piece:
                self._total_bytes += 1
                if self._total_bytes > self._max_total_bytes:
                    raise ValueError("stream limit")
                if self._skip_lf:
                    self._skip_lf = False
                    if byte == 10:
                        continue
                self._event_bytes += 1
                if self._event_bytes > self._max_event_bytes:
                    raise ValueError("event limit")
                if byte in (10, 13):
                    self._skip_lf = byte == 13
                    line = bytes(self._line).decode("utf-8")
                    self._line.clear()
                    if not line:
                        if self._data:
                            data = "\n".join(self._data)
                            self._data.clear()
                            if data == "[DONE]":
                                self.done = True
                                break
                            event = json.loads(
                                data,
                                parse_float=_number,
                                parse_constant=_constant,
                                object_pairs_hook=_unique_object,
                            )
                            if not isinstance(event, dict):
                                raise ValueError("event must be an object")
                            events.append(event)
                        self._event_bytes = 0
                    elif line.startswith("data:"):
                        value = line[5:]
                        self._data.append(value[1:] if value.startswith(" ") else value)
                    elif line == "data":
                        self._data.append("")
                else:
                    self._line.append(byte)
        except Exception:
            self.failed = True
        return events

    def finish(self) -> bool:
        """Report whether the stream ended with a complete SSE event."""
        if self._line or self._data:
            self.failed = True
        return not self.failed
