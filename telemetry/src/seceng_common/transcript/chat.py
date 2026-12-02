"""Bounded asynchronous conversion of direct chat HTTP observations."""

from __future__ import annotations

import json
import math
import queue
import re
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from seceng_common.genai import model_call_parent, model_response_failed
from seceng_common.relay.sse import _constant, _unique_object

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,99}\Z")
ChatSink = Callable[[dict[str, Any], datetime], bool]


class AsyncChatRecorder:
    """Parse raw provider responses off the caller path, preserving decimal costs.

    The sink must scrub before it persists content. A successful submission is
    not a durability acknowledgment; the owner must close this recorder and
    drain its sink before producing or uploading a transcript.
    """

    def __init__(
        self,
        sink: ChatSink,
        *,
        role: str,
        conversation: str,
        key_name: str,
        provider: str,
        queue_size: int,
        max_observation_bytes: int,
    ) -> None:
        if (
            any(
                not isinstance(value, str) or not _NAME.fullmatch(value)
                for value in (role, conversation, key_name, provider)
            )
            or type(queue_size) is not int
            or queue_size <= 0
            or type(max_observation_bytes) is not int
            or max_observation_bytes <= 0
        ):
            raise ValueError("invalid chat recorder configuration")
        self._sink = sink
        self._role, self._conversation, self._key_name = role, conversation, key_name
        self._provider = provider
        self._max_observation_bytes = max_observation_bytes
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=queue_size)
        self._lock = threading.Lock()
        self._closed = False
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
                self._queue.put_nowait(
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
                    }
                )
                return True
            except Exception:
                self._dropped += 1
                return False

    @staticmethod
    def _object(body: bytes) -> dict[str, Any]:
        value = json.loads(
            body, parse_float=Decimal, parse_constant=_constant, object_pairs_hook=_unique_object
        )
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
            try:
                observation = self._queue.get(timeout=0.1)
            except queue.Empty:
                with self._lock:
                    if self._closed and self._queue.empty():
                        return
                continue
            try:
                if not self._sink(self._convert(observation), observation["timestamp"]):
                    with self._lock:
                        self._dropped += 1
                        self._sink_rejections += 1
            except Exception:
                with self._lock:
                    self._dropped += 1
            finally:
                self._queue.task_done()

    def close(self, timeout: float) -> bool:
        """Stop accepting observations and wait for the queue to drain."""
        with self._lock:
            self._closed = True
        if type(timeout) not in (int, float) or not math.isfinite(timeout):
            return False
        self._thread.join(timeout=max(0.0, timeout))
        return not self._thread.is_alive()

    @property
    def dropped(self) -> int:
        with self._lock:
            return self._dropped

    @property
    def sink_rejections(self) -> int:
        """Rejected submissions that the journal also counts as dropped."""
        with self._lock:
            return self._sink_rejections
