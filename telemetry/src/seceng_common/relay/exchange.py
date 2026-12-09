"""Observe a model exchange for a relay spool without controlling forwarding."""

from __future__ import annotations

import math
import time
from datetime import UTC, datetime
from typing import Any, Protocol

from seceng_common.genai import model_response_failed
from seceng_common.json_codec import dumps, loads
from seceng_common.relay.chat_stream import ChatStreamAssembler
from seceng_common.relay.http import CLIENT_DISCONNECTED
from seceng_common.relay.responses_stream import ResponsesStreamAssembler
from seceng_common.scrubber import _sensitive_key
from seceng_common.trace_context import valid_span_id, valid_traceparent


class SpoolSink(Protocol):
    def submit(self, record: bytes) -> bool: ...


class RecordSink(Protocol):
    """A sink that takes the built record itself, without serialising it first.

    ``size`` estimates the record's bytes, so a bounded queue can charge it.
    """

    def submit_record(self, record: dict[str, Any], size: int | None = None) -> bool: ...


def _json_object(raw: bytes) -> dict[str, Any]:
    value = loads(raw)
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return value


def _drop_secret_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _drop_secret_fields(item)
            for key, item in value.items()
            if not _sensitive_key(key, item)
        }
    if isinstance(value, list):
        return [_drop_secret_fields(item) for item in value]
    return value


class RelayExchange:
    """Capture one request and response; errors never affect forwarded bytes.

    The caller forwards original bytes and independently feeds copies here.
    The sink must be a bounded asynchronous spool with a scrubber; one with
    ``submit_record`` receives the record as built.
    """

    def __init__(
        self,
        request: bytes,
        *,
        api: str,
        role: str,
        conversation: str,
        sink: SpoolSink | RecordSink,
        max_request_bytes: int,
        max_response_bytes: int,
        max_event_bytes: int,
        generation_id: str | None = None,
        streaming: bool = False,
        observed_at: datetime | None = None,
        key_name: str | None = None,
        provider: str | None = None,
        attempt: int | None = None,
        parent_span_id: str | None = None,
        model_traceparent: str | None = None,
    ) -> None:
        self._sink = sink
        self._started = time.monotonic()
        self._when = observed_at or datetime.now(UTC)
        self._api = api
        self._role = role
        self._conversation = conversation
        self._key_name = key_name
        self._provider = provider
        self._attempt = attempt
        self._parent_span_id = parent_span_id
        self._model_traceparent = valid_traceparent(model_traceparent)
        self._id = generation_id
        self._limit = max_response_bytes
        self._response = bytearray()
        self._finished = False
        self._valid = False
        self._stream: ChatStreamAssembler | ResponsesStreamAssembler | None = None
        self._request: dict[str, Any] = {}
        try:
            if (
                api not in {"chat", "responses"}
                or not isinstance(request, bytes)
                or type(max_request_bytes) is not int
                or type(max_response_bytes) is not int
                or type(max_event_bytes) is not int
                or min(max_request_bytes, max_response_bytes, max_event_bytes) <= 0
                or len(request) > max_request_bytes
                or not isinstance(role, str)
                or not isinstance(conversation, str)
                or (key_name is not None and not isinstance(key_name, str))
                or (provider is not None and not isinstance(provider, str))
                or (attempt is not None and (type(attempt) is not int or attempt < 0))
                or (parent_span_id is not None and not valid_span_id(parent_span_id))
                or not isinstance(self._when, datetime)
                or self._when.utcoffset() is None
            ):
                raise ValueError
            self._request = _json_object(request)
            messages = self._request.get("messages" if api == "chat" else "input")
            if not isinstance(messages, (list, str)) or (
                api == "chat" and not isinstance(messages, list)
            ):
                raise ValueError
            if streaming:
                assembler = ChatStreamAssembler if api == "chat" else ResponsesStreamAssembler
                self._stream = assembler(
                    max_event_bytes=max_event_bytes,
                    max_total_bytes=max_response_bytes,
                    header_generation_id=generation_id,
                )
            self._valid = True
        except Exception:
            # Neither malformed telemetry nor observer setup may stop the call.
            self._valid = False

    def feed(self, chunk: bytes) -> None:
        """Observe a response chunk after it has been forwarded to the caller."""
        if not self._valid or self._finished:
            return
        try:
            if not isinstance(chunk, bytes):
                raise ValueError
            if self._stream is not None:
                self._stream.feed(chunk)
            elif len(self._response) + len(chunk) <= self._limit:
                self._response.extend(chunk)
            else:
                raise ValueError
        except Exception:
            self._valid = False

    def finish(
        self,
        *,
        status_code: int | None,
        error_class: str | None = None,
        latency_seconds: float | None = None,
        finished_at: datetime | None = None,
    ) -> bool:
        """Submit one observation, returning false if capture or queuing failed."""
        if self._finished:
            return False
        self._finished = True
        if not self._valid:
            return False
        try:
            latency = (
                time.monotonic() - self._started if latency_seconds is None else latency_seconds
            )
            if not math.isfinite(latency) or latency < 0:
                raise ValueError
            ended = finished_at or datetime.now(UTC)
            if not isinstance(ended, datetime) or ended.utcoffset() is None:
                raise ValueError
            # The provider finished a call the box never fully received: it is
            # billed, so its response is kept, and the record says so.
            disconnected = error_class == CLIENT_DISCONNECTED
            failed = (None if disconnected else error_class) or (
                "HTTPStatusError" if status_code is not None and status_code >= 400 else None
            )
            response: dict[str, Any] | None = None
            observed: dict[str, Any] = {}
            if self._stream is not None:
                observed = self._stream.result()
                response = observed if self._api == "chat" else observed.get("response")
                if not failed and observed.get("terminal_event") == "response.failed":
                    failed = "ModelResponseError"
                if not failed and not observed.get("complete"):
                    failed = "IncompleteStream"
            elif self._response and not failed:
                try:
                    response = _json_object(bytes(self._response))
                except (ValueError, UnicodeError, RecursionError):
                    failed = "InvalidResponse"
            elif not failed:
                failed = "InvalidResponse"
            if response is not None and not isinstance(response, dict):
                raise ValueError
            if not failed and (
                model_response_failed(response)
                or any(event.get("error") for event in observed.get("stream_events", []))
            ):
                failed = "ModelResponseError"
            usage = (
                observed.get("usage")
                if self._stream is not None
                else (response.get("usage") if response else None)
            )
            usage = usage if isinstance(usage, dict) else {}
            prompt_details = usage.get("prompt_tokens_details") or usage.get("input_tokens_details")
            completion_details = usage.get("completion_tokens_details") or usage.get(
                "output_tokens_details"
            )
            raw_messages = self._request["messages" if self._api == "chat" else "input"]
            messages = raw_messages if isinstance(raw_messages, list) else [raw_messages]
            generation_id = self._id or observed.get("generation_id")
            if not generation_id and response:
                generation_id = response.get("id")
            payload = {
                "role": self._role,
                "key_name": self._key_name,
                "provider": self._provider,
                "attempt": self._attempt,
                **({"parent_span_id": self._parent_span_id} if self._parent_span_id else {}),
                **(
                    {"model_traceparent": self._model_traceparent}
                    if self._model_traceparent
                    else {}
                ),
                "started_at": self._when.astimezone(UTC).isoformat(),
                "conversation": self._conversation,
                "messages": messages,
                "request_format": self._api,
                "input_was_string": isinstance(raw_messages, str),
                "tools": self._request.get("tools"),
                "parameters": _drop_secret_fields(
                    {
                        key: value
                        for key, value in self._request.items()
                        if key not in {"messages", "input", "tools"}
                    }
                ),
                "response": None if failed else response,
                "response_complete": observed.get("complete")
                if self._stream is not None
                else response is not None,
                "model": (response or {}).get("model") or self._request.get("model"),
                "upstream_provider": (response or {}).get("provider"),
                "generation_id": generation_id,
                "usage": usage,
                "input_tokens": usage.get("prompt_tokens", usage.get("input_tokens")),
                "output_tokens": usage.get("completion_tokens", usage.get("output_tokens")),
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
                "latency_seconds": latency,
                "error_class": failed,
                "status_code": status_code,
                "client_disconnected": disconnected,
            }
            record = {
                "ts": ended.astimezone(UTC).isoformat(),
                "record_type": "llm_call",
                "payload": payload,
            }
            if hasattr(self._sink, "submit_record"):
                return bool(self._sink.submit_record(record))
            return self._sink.submit(dumps(record).encode("utf-8"))
        except Exception:
            return False
