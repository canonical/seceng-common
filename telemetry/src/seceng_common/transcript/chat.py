"""Bounded asynchronous conversion of direct chat HTTP observations."""

from __future__ import annotations

import math
import re
import threading
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from seceng_common import json_codec
from seceng_common.genai import model_call_parent, model_response_failed

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,99}\Z")
ChatSink = Callable[[dict[str, Any], datetime], bool]
#: The body bytes that may wait for the converter before a new observation is dropped.
DEFAULT_QUEUED_BYTES = 64 * 1024 * 1024


class AsyncChatRecorder:
    """Parse raw provider responses off the caller path, preserving decimal costs.

    The sink must scrub before it persists content. A successful submission is
    not a durability acknowledgment; the owner must close this recorder and
    drain its sink before producing or uploading a transcript.

    Observations queue by their body bytes, up to ``max_queued_bytes``: a burst
    is queued whole, and one is dropped, and counted, only when that much
    already waits. ``close`` waits for the queue to drain, without a limit
    unless given one; an observation still queued when a bounded close gives
    up is counted as dropped.
    """

    def __init__(
        self,
        sink: ChatSink,
        *,
        role: str,
        conversation: str,
        key_name: str,
        provider: str,
        max_observation_bytes: int,
        max_queued_bytes: int = DEFAULT_QUEUED_BYTES,
    ) -> None:
        if (
            any(
                not isinstance(value, str) or not _NAME.fullmatch(value)
                for value in (role, conversation, key_name, provider)
            )
            or type(max_queued_bytes) is not int
            or max_queued_bytes <= 0
            or type(max_observation_bytes) is not int
            or max_observation_bytes <= 0
        ):
            raise ValueError("invalid chat recorder configuration")
        self._sink = sink
        self._role, self._conversation, self._key_name = role, conversation, key_name
        self._provider = provider
        self._max_observation_bytes = max_observation_bytes
        self._max_queued_bytes = max_queued_bytes
        self._items: deque[tuple[dict[str, Any], int]] = deque()
        self._queued_bytes = 0
        self._lock = threading.Lock()
        self._ready = threading.Condition(self._lock)
        self._closed = False
        self._abandoned = False
        self._dropped = 0
        self._sink_rejections = 0
        self._thread = threading.Thread(target=self._run, name="chat-recorder", daemon=True)
        self._thread.start()

    def submit(self, observation: dict[str, Any]) -> bool:
        """Queue bounded immutable HTTP bodies without waiting for disk or network."""
        with self._lock:
            try:
                request = observation.get("request_json")
                response = observation.get("response_json")
                timestamp = observation.get("timestamp")
                parent = observation.get("parent_span_id")
                if (
                    self._closed
                    or not isinstance(request, bytes)
                    or (response is not None and not isinstance(response, bytes))
                    or len(request) + len(response or b"") > self._max_observation_bytes
                    or not isinstance(timestamp, datetime)
                    or timestamp.utcoffset() is None
                    or (
                        parent is not None
                        and (
                            not isinstance(parent, str)
                            or re.fullmatch(r"[0-9a-f]{16}", parent) is None
                            or parent == "0000000000000000"
                        )
                    )
                ):
                    raise ValueError
                size = len(request) + len(response or b"")
                # One larger than the whole bound still goes in alone, behind an empty queue.
                if self._queued_bytes and self._queued_bytes + size > self._max_queued_bytes:
                    raise ValueError
                self._items.append(
                    (
                        {
                            "request_json": request,
                            "response_json": response,
                            "timestamp": timestamp.astimezone(UTC),
                            "attempt": observation.get("attempt"),
                            "latency_seconds": observation.get("latency_seconds"),
                            "error_class": observation.get("error_class"),
                            "status_code": observation.get("status_code"),
                            "parent_span_id": parent,
                            "model_traceparent": model_call_parent(),
                            "generation_id": observation.get("generation_id"),
                        },
                        size,
                    )
                )
                self._queued_bytes += size
                self._ready.notify()
                return True
            except Exception:
                self._dropped += 1
                return False

    @staticmethod
    def _object(body: bytes) -> dict[str, Any]:
        value = json_codec.loads(body)
        if not isinstance(value, dict):
            raise ValueError("invalid chat observation")
        return value

    def _convert(self, observation: dict[str, Any]) -> dict[str, Any]:
        request = self._object(observation["request_json"])
        if not isinstance(request.get("messages"), list):
            raise ValueError("invalid chat observation")
        response_data = observation["response_json"]
        error_class = observation.get("error_class")
        try:
            response = self._object(response_data) if response_data else None
        except (ValueError, TypeError, UnicodeError, RecursionError):
            error_class = error_class or "InvalidResponse"
            response = {"unparsed_body": response_data.decode("utf-8", errors="replace")}
        usage = response.get("usage") if response else None
        usage = usage if isinstance(usage, dict) else {}
        prompt_details = usage.get("prompt_tokens_details")
        completion_details = usage.get("completion_tokens_details")
        if error_class is None and model_response_failed(response):
            error_class = "ProviderError"
        return {
            **(
                {"parent_span_id": observation["parent_span_id"]}
                if observation["parent_span_id"]
                else {}
            ),
            **(
                {"model_traceparent": parent}
                if (parent := observation["model_traceparent"])
                else {}
            ),
            "role": self._role,
            "conversation": self._conversation,
            "key_name": self._key_name,
            "provider": self._provider,
            "model": response.get("model", request.get("model"))
            if response
            else request.get("model"),
            "messages": request["messages"],
            "tools": request.get("tools"),
            "parameters": {
                key: value for key, value in request.items() if key not in {"messages", "tools"}
            },
            "response": response,
            "generation_id": observation["generation_id"]
            or (response.get("id") if response else None),
            "upstream_provider": response.get("provider") if response else None,
            "usage": usage,
            "input_tokens": usage.get("prompt_tokens"),
            "output_tokens": usage.get("completion_tokens"),
            "cached_tokens": prompt_details.get("cached_tokens")
            if isinstance(prompt_details, dict)
            else None,
            "cache_write_tokens": prompt_details.get("cache_write_tokens")
            if isinstance(prompt_details, dict)
            else None,
            "reasoning_tokens": completion_details.get("reasoning_tokens")
            if isinstance(completion_details, dict)
            else None,
            "cost_usd": usage.get("cost"),
            "latency_seconds": observation.get("latency_seconds"),
            "attempt": observation.get("attempt"),
            "status_code": observation.get("status_code"),
            "error_class": error_class,
        }

    def _run(self) -> None:
        while True:
            with self._ready:
                while not self._items and not self._closed:
                    self._ready.wait()
                if not self._items or self._abandoned:
                    return
                observation, size = self._items.popleft()
            try:
                if not self._sink(self._convert(observation), observation["timestamp"]):
                    with self._lock:
                        self._dropped += 1
                        self._sink_rejections += 1
            except Exception:
                with self._lock:
                    self._dropped += 1
            finally:
                with self._lock:
                    self._queued_bytes -= size

    def close(self, timeout: float | None = None) -> bool:
        """Stop accepting observations and wait for the queue to drain; false if it did not.

        ``None`` waits as long as converting the queue takes. A bounded close that
        gives up counts every observation still queued as dropped, and the rest are
        never written, so the count stays honest.
        """
        with self._ready:
            self._closed = True
            self._ready.notify()
        if timeout is not None and (
            type(timeout) not in (int, float) or not math.isfinite(timeout)
        ):
            return False
        self._thread.join(timeout=None if timeout is None else max(0.0, timeout))
        if not self._thread.is_alive():
            return True
        with self._lock:
            if not self._abandoned:
                self._abandoned = True
                self._dropped += len(self._items)
                self._items.clear()
        return False

    @property
    def pending(self) -> int:
        """Observations accepted and not yet converted."""
        with self._lock:
            return len(self._items)

    @property
    def dropped(self) -> int:
        with self._lock:
            return self._dropped

    @property
    def sink_rejections(self) -> int:
        """Rejected submissions that the journal also counts as dropped."""
        with self._lock:
            return self._sink_rejections
