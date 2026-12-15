"""Assemble an observed OpenAI-compatible chat stream without intercepting it."""

from __future__ import annotations

from typing import Any

from seceng_common.relay.sse import Parsing, SSEObserver


class ChatStreamAssembler:
    """Rebuild chat deltas while retaining bounded raw events for uncommon fields.

    This is an observer only: callers must forward the original bytes themselves.
    It does not implement a relay or the Responses API's item-based format.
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
        self._id: str | None = None
        self._id_conflict = False
        self._events: list[dict[str, Any]] = []
        self._choices: dict[int, dict[str, Any]] = {}
        self._usage: dict[str, Any] | None = None
        self._failed = False

    @property
    def unparsed(self) -> bool:
        """Whether a large event found no host parse slot in time."""
        return self._observer.unparsed

    def feed(self, piece: bytes) -> None:
        """Observe one wire chunk; malformed telemetry never affects forwarding."""
        if self._failed:
            return
        try:
            for event in self._observer.feed(piece):
                self._events.append(event)
                self._merge(event)
        except Exception:
            self._failed = True

    def detach(self) -> tuple[SSEObserver, dict[str, Any]]:
        """Stop keeping content; return the parser, mid-stream, and the usage and ID seen so far."""
        seen = {"usage": self._usage, "id": None if self._id_conflict else self._id}
        self._events, self._choices, self._failed = [], {}, True
        return self._observer, {key: value for key, value in seen.items() if value is not None}

    def _merge(self, event: dict[str, Any]) -> None:
        identifier = event.get("id")
        if isinstance(identifier, str) and identifier:
            if self._id is not None and self._id != identifier:
                self._id_conflict = True
            elif self._id is None:
                self._id = identifier
        if isinstance(event.get("usage"), dict):
            self._usage = event["usage"]
        choices = event.get("choices") or []
        if not isinstance(choices, list):
            raise ValueError("invalid choices")
        for choice in choices:
            if not isinstance(choice, dict):
                raise ValueError("invalid choice")
            index = choice.get("index")
            if type(index) is not int or not 0 <= index < 256:
                raise ValueError("invalid choice index")
            state = self._choices.setdefault(index, {"message": {}, "tools": {}})
            delta = choice.get("delta") or {}
            if not isinstance(delta, dict):
                raise ValueError("invalid delta")
            message = state["message"]
            for key in ("content", "reasoning"):
                value = delta.get(key)
                if isinstance(value, str):
                    message.setdefault(key, []).append(value)
            if isinstance(delta.get("role"), str):
                message["role"] = delta["role"]
            for tool in delta.get("tool_calls") or []:
                if not isinstance(tool, dict):
                    raise ValueError("invalid tool call")
                number = tool.get("index")
                if type(number) is not int or not 0 <= number < 1024:
                    raise ValueError("invalid tool index")
                target = state["tools"].setdefault(number, {"function": {}})
                for key in ("id", "type"):
                    if isinstance(tool.get(key), str):
                        target[key] = tool[key]
                function = tool.get("function") or {}
                if not isinstance(function, dict):
                    raise ValueError("invalid tool function")
                for key in ("name", "arguments"):
                    if isinstance(function.get(key), str):
                        target["function"].setdefault(key, []).append(function[key])
            if choice.get("finish_reason") is not None:
                state["finish_reason"] = choice["finish_reason"]

    def result(self) -> dict[str, Any]:
        """Return the observed response, including its completeness and raw deltas."""
        valid = self._observer.finish() and not self._failed
        choices = []
        for index, state in sorted(self._choices.items()):
            message = dict(state["message"])
            for key in ("content", "reasoning"):
                if key in message:
                    message[key] = "".join(message[key])
            if state["tools"]:
                message["tool_calls"] = [
                    {
                        **item,
                        "function": {
                            key: "".join(parts) for key, parts in item["function"].items()
                        },
                    }
                    for _, item in sorted(state["tools"].items())
                ]
            choices.append(
                {"index": index, "message": message, "finish_reason": state.get("finish_reason")}
            )
        return {
            "generation_id": self._header_id or (None if self._id_conflict else self._id),
            "choices": choices,
            "usage": self._usage,
            "stream_events": self._events,
            "complete": valid and self._observer.done,
        }
