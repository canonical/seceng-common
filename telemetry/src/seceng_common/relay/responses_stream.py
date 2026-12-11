"""Observe OpenAI-compatible Responses events without changing the wire stream."""

from __future__ import annotations

from typing import Any

from seceng_common.relay.sse import Parsing, SSEObserver

_TERMINAL = frozenset({"response.completed", "response.failed", "response.incomplete"})


class ResponsesStreamAssembler:
    """Keep bounded events and the authoritative terminal response object.

    The terminal event contains the complete output items and usage. On an
    interrupted stream only the observed events are returned; inventing a
    complete response from deltas could silently lose tools or usage.
    This observer does not forward bytes or implement the relay service.
    """

    def __init__(
        self,
        *,
        max_event_bytes: int,
        max_total_bytes: int,
        header_generation_id: str | None = None,
        parsing: Parsing | None = None,
    ) -> None:
        self._observer = SSEObserver(
            max_event_bytes=max_event_bytes, max_total_bytes=max_total_bytes, parsing=parsing
        )
        self._header_id = header_generation_id if isinstance(header_generation_id, str) else None
        self._events: list[dict[str, Any]] = []
        self._response: dict[str, Any] | None = None
        self._terminal: str | None = None
        self._id: str | None = None
        self._id_conflict = False
        self._failed = False

    @property
    def unparsed(self) -> bool:
        """Whether a large event found no host parse slot in time."""
        return self._observer.unparsed

    def feed(self, piece: bytes) -> None:
        """Observe arbitrary chunks; errors affect the recording only."""
        if self._failed:
            return
        try:
            for event in self._observer.feed(piece):
                self._events.append(event)
                self._merge(event)
        except Exception:
            self._failed = True

    def detach(self) -> tuple[SSEObserver, dict[str, Any]]:
        """Stop keeping content; return the parser, mid-stream, and the ID seen so far."""
        seen = None if self._id_conflict else self._id
        self._events, self._response, self._failed = [], None, True
        return self._observer, {"id": seen} if seen is not None else {}

    def _merge(self, event: dict[str, Any]) -> None:
        event_type = event.get("type")
        if not isinstance(event_type, str) or self._terminal is not None:
            raise ValueError("invalid response event sequence")
        response = event.get("response")
        if response is not None and not isinstance(response, dict):
            raise ValueError("invalid response")
        if isinstance(response, dict):
            identifier = response.get("id")
            if isinstance(identifier, str) and identifier:
                if self._id is not None and self._id != identifier:
                    self._id_conflict = True
                elif self._id is None:
                    self._id = identifier
        if event_type in _TERMINAL:
            if not isinstance(response, dict):
                raise ValueError("terminal event missing response")
            self._terminal = event_type
            self._response = response

    def result(self) -> dict[str, Any]:
        """Return the final response if present and mark incomplete observations."""
        valid = self._observer.finish() and not self._failed and not self._id_conflict
        return {
            "generation_id": self._header_id or (None if self._id_conflict else self._id),
            "response": self._response,
            "usage": self._response.get("usage") if self._response else None,
            "terminal_event": self._terminal,
            "stream_events": self._events,
            "complete": valid and self._terminal is not None,
        }
