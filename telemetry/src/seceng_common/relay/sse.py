"""Bounded, observational SSE parsing for the recording relay's streams."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any

from seceng_common.json_codec import loads
from seceng_common.relay.http import SMALL_PARSE_BYTES

#: An event that found no parse slot: it is skipped, and the stream read on.
_SKIPPED = object()

Parsing = Callable[[], AbstractContextManager[bool]]


class SSEObserver:
    """Observe response bytes without controlling or altering their forwarding.

    JSON data events are returned in order, preserving decimal precision. The
    chat and responses assemblers build each call's response from them. An
    event over ``SMALL_PARSE_BYTES`` is parsed inside a host parse slot, as a
    whole body is: a Responses stream's terminal event carries the whole
    response.
    """

    def __init__(
        self, *, max_event_bytes: int, max_total_bytes: int, parsing: Parsing | None = None
    ) -> None:
        self._max_event_bytes = max_event_bytes
        self._max_total_bytes = max_total_bytes
        self._parsing = parsing
        #: A large event found no parse slot in time: it was skipped, and the
        #: events after it are still returned.
        self.unparsed = False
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
                            event = self._parse(data)
                            if event is not _SKIPPED:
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

    def _parse(self, data: str) -> Any:
        if self._parsing is None or len(data) <= SMALL_PARSE_BYTES:
            return loads(data)
        with self._parsing() as held:
            if not held:
                self.unparsed = True
                return _SKIPPED
            return loads(data)

    def finish(self) -> bool:
        """Report whether the stream ended with a complete SSE event."""
        if self._line or self._data:
            self.failed = True
        return not self.failed
