"""Observe a forwarded request for a relay spool without controlling forwarding."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Protocol

from seceng_common.genai import model_response_failed
from seceng_common.json_codec import dumps, loads
from seceng_common.relay.chat_stream import ChatStreamAssembler
from seceng_common.relay.http import (
    CLIENT_DISCONNECTED,
    MAX_PARSED_REQUEST_BYTES,
    SMALL_PARSE_BYTES,
    STREAM_EXPANSION,
    StreamBytes,
)
from seceng_common.relay.responses_stream import ResponsesStreamAssembler
from seceng_common.relay.sse import SSEObserver
from seceng_common.scrubber import _sensitive_key
from seceng_common.trace_context import valid_span_id, valid_traceparent


class SpoolSink(Protocol):
    def submit(self, record: bytes) -> bool: ...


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


#: The path each model API is called on; a short record names its own path.
_API_PATHS = {"chat": "/api/v1/chat/completions", "responses": "/api/v1/responses"}
_TOKEN = re.compile(r"[A-Z][A-Z0-9-]{0,31}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}\Z")
_MAX_PATH_CHARS = 256


def _identifier(value: Any) -> str | None:
    """A model, provider or generation identifier, never free text."""
    return value if isinstance(value, str) and _ID.fullmatch(value) else None


def _numbers(value: Any, depth: int = 0) -> Any:
    """Only the numbers of a usage object, nested at most twice: never text."""
    if isinstance(value, dict) and depth < 3:
        kept = {
            key: _numbers(item, depth + 1)
            for key, item in value.items()
            if isinstance(key, str) and _ID.fullmatch(key)
        }
        return {key: item for key, item in kept.items() if item is not None}
    if isinstance(value, (int, float, Decimal)) and not isinstance(value, bool):
        return value
    return None


def _usage_fields(usage: dict[str, Any]) -> dict[str, Any]:
    prompt = usage.get("prompt_tokens_details") or usage.get("input_tokens_details")
    completion = usage.get("completion_tokens_details") or usage.get("output_tokens_details")
    return {
        "input_tokens": usage.get("prompt_tokens", usage.get("input_tokens")),
        "output_tokens": usage.get("completion_tokens", usage.get("output_tokens")),
        "cached_tokens": prompt.get("cached_tokens") if isinstance(prompt, dict) else None,
        "cache_write_tokens": prompt.get("cache_write_tokens")
        if isinstance(prompt, dict)
        else None,
        "reasoning_tokens": completion.get("reasoning_tokens")
        if isinstance(completion, dict)
        else None,
        "cost_usd": usage.get("cost"),
    }


class RelayExchange:
    """Record one forwarded request; errors never affect forwarded bytes.

    The caller forwards original bytes and independently feeds copies here.
    The sink must be a bounded asynchronous spool with a scrubber.

    The request is kept as bytes while the call runs. It is parsed when the
    call ends, with the response, inside one host parse slot (``parsing``),
    and the record leaves that slot serialised: a parsed history can take
    forty times its bytes, so none lives outside a slot. A call of at most
    ``SMALL_PARSE_BYTES``, request and response together, needs no slot.
    Without a slot in time the record is short, and still carries the usage,
    cost and generation ID of a small response, or of a stream's small events.

    A model call (``api`` ``chat`` or ``responses``) is recorded whole: its
    history, parameters and response. Any other request, and a model call
    whose content cannot be captured (a body over the parse cap, an
    unparsable request, a compressed or oversized response), gets a short
    record instead: its method, its normalised path, status, timing, sizes,
    and the usage and cost its response reports, never its content. Every
    request this observes yields one record, so the capture's ``observed``
    count stays the number of records a lossless spool holds.

    A recorded stream's parsed events are held until the call ends, so each
    piece is charged to ``stream_bytes`` before it is parsed, at
    ``STREAM_EXPANSION`` times its size, and released with the record. A
    piece the charge refuses ends the content record there: the events kept
    are dropped and the rest of the stream is read for its usage alone, so
    the call's short record still carries its cost.
    """

    def __init__(
        self,
        request: bytes,
        *,
        api: str,
        role: str,
        conversation: str,
        sink: SpoolSink,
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
        method: str = "POST",
        path: str | None = None,
        content: bool = True,
        parse_response: bool = True,
        parsing: Callable[[], AbstractContextManager[bool]] | None = None,
        stream_bytes: StreamBytes | None = None,
    ) -> None:
        self._sink = sink
        self._stream_bytes = stream_bytes
        self._held = 0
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
        # A whole response body is parsed only up to the parse cap, as a request is.
        self._parse_limit = min(max_response_bytes, MAX_PARSED_REQUEST_BYTES)
        self._parsing = parsing
        self._response = bytearray()
        self._finished = False
        self._valid = False
        self._stream: ChatStreamAssembler | ResponsesStreamAssembler | None = None
        self._request: dict[str, Any] = {}
        self._raw_request = b""
        self._method = method
        self._path = path if path is not None else _API_PATHS.get(api, "/")
        self._request_bytes = len(request) if isinstance(request, bytes) else 0
        self._response_bytes = 0
        # The short record reads usage from the response: a JSON body up to the
        # response cap, or the events of a stream. Content is never kept.
        self._content = content and api in _API_PATHS
        self._short_body: bytearray | None = bytearray() if parse_response else None
        self._short_events: SSEObserver | None = None
        self._short_usage: dict[str, Any] = {}
        try:
            if (
                api not in {"chat", "responses", "other"}
                or not isinstance(request, bytes)
                or type(max_request_bytes) is not int
                or type(max_response_bytes) is not int
                or type(max_event_bytes) is not int
                or min(max_request_bytes, max_response_bytes, max_event_bytes) <= 0
                or not isinstance(role, str)
                or not isinstance(conversation, str)
                or not isinstance(method, str)
                or not isinstance(self._path, str)
                or (key_name is not None and not isinstance(key_name, str))
                or (provider is not None and not isinstance(provider, str))
                or (attempt is not None and (type(attempt) is not int or attempt < 0))
                or (parent_span_id is not None and not valid_span_id(parent_span_id))
                or not isinstance(self._when, datetime)
                or self._when.utcoffset() is None
            ):
                raise ValueError
            self._valid = True
        except Exception:
            # Neither malformed telemetry nor observer setup may stop the call.
            self._valid = False
            return
        # An event is a body too: none is parsed past the parse cap.
        max_event_bytes = min(max_event_bytes, MAX_PARSED_REQUEST_BYTES)
        if streaming and parse_response:
            self._short_body = None
            self._short_events = SSEObserver(
                max_event_bytes=max_event_bytes,
                max_total_bytes=max_response_bytes,
                parsing=parsing,
            )
        if not self._content:
            return
        if len(request) > max_request_bytes:
            # A call whose content cannot be read is still recorded, briefly.
            self._fall_back()
            return
        self._raw_request = request
        if streaming:
            assembler = ChatStreamAssembler if api == "chat" else ResponsesStreamAssembler
            self._stream = assembler(
                max_event_bytes=max_event_bytes,
                max_total_bytes=max_response_bytes,
                header_generation_id=generation_id,
                parsing=parsing,
            )
            # The content record reads usage from its own assembler.
            self._short_events = None

    def _parse_slot(self) -> AbstractContextManager[bool]:
        """A host parse slot for one whole body, or always one without a host budget."""
        return self._parsing() if self._parsing is not None else nullcontext(True)

    def _fall_back(self) -> None:
        self._content = False
        self._request = {}
        self._raw_request = b""
        self._stream = None
        self._response = bytearray()
        self._release()

    def _hold(self, count: int) -> bool:
        """Charge a stream piece's parsed size before it is parsed; false if refused."""
        if self._stream_bytes is None:
            return True
        cost = count * STREAM_EXPANSION
        if not self._stream_bytes[0](cost):
            return False
        self._held += cost
        return True

    def _release(self) -> None:
        if self._held and self._stream_bytes is not None:
            held, self._held = self._held, 0
            self._stream_bytes[1](held)

    def _usage_only(self) -> None:
        """Drop the stream's content and read the rest of it for its usage, mid-event."""
        if self._stream is None:
            return
        observer, seen = self._stream.detach()
        self._fall_back()
        self._short_events = observer
        self._short_usage.update(seen)

    def discard(self) -> None:
        """Drop everything held for a call that will not be recorded, and its charge."""
        self._finished = True
        self._fall_back()
        self._short_events = self._short_body = None

    def feed(self, chunk: bytes) -> None:
        """Observe a response chunk after it has been forwarded to the caller."""
        if not self._valid or self._finished or not isinstance(chunk, bytes):
            return
        self._response_bytes += len(chunk)
        if self._content:
            try:
                if self._stream is not None and self._hold(len(chunk)):
                    self._stream.feed(chunk)
                    if self._stream.unparsed:
                        # A large event found no parse slot: the rest is read for its usage.
                        self._usage_only()
                    return
                if self._stream is not None:
                    # Past the byte budget: this piece and the rest are read for usage.
                    self._usage_only()
                elif len(self._response) + len(chunk) <= self._parse_limit:
                    self._response.extend(chunk)
                    return
                else:
                    raise ValueError
            except Exception:
                self._fall_back()
                return
        try:
            if self._short_events is not None:
                for event in self._short_events.feed(chunk):
                    self._note_usage(event)
            elif self._short_body is not None:
                if len(self._short_body) + len(chunk) <= self._parse_limit:
                    self._short_body.extend(chunk)
                else:
                    self._short_body = None
        except Exception:
            self._short_events = self._short_body = None

    def _note_usage(self, event: dict[str, Any]) -> None:
        """Keep a stream event's usage, model and ID; the rest of it is content."""
        for source in (event, event.get("response")):
            if isinstance(source, dict):
                self._keep_usage(self._short_usage, source)

    @staticmethod
    def _keep_usage(found: dict[str, Any], source: dict[str, Any]) -> None:
        for key in ("usage", "model", "id", "provider"):
            if source.get(key) is not None:
                found[key] = source[key]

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
            # A short record with no body to read parses nothing, so needs no slot,
            # and neither does a small call.
            whole = (self._content or bool(self._short_body)) and (
                len(self._raw_request) + self._response_bytes > SMALL_PARSE_BYTES
            )
            with self._parse_slot() if whole else nullcontext(True) as held:
                payload: dict[str, Any] | None = None
                if self._content and held:
                    try:
                        payload = self._content_payload(failed, status_code, latency, disconnected)
                    except Exception:
                        payload = None
                if payload is None:
                    payload = self._short_payload(
                        failed, status_code, latency, disconnected, parse=held
                    )
                line = dumps(
                    {
                        "ts": ended.astimezone(UTC).isoformat(),
                        "record_type": "llm_call",
                        "payload": payload,
                    }
                ).encode("utf-8")
                # Nothing parsed outlives the slot.
                payload = None
                self._request, self._raw_request = {}, b""
                self._response = bytearray()
            return self._sink.submit(line)
        except Exception:
            return False
        finally:
            self._stream = None
            self._release()

    def _attribution(self) -> dict[str, Any]:
        return {
            "role": self._role,
            "key_name": self._key_name,
            "provider": self._provider,
            "attempt": self._attempt,
            **({"parent_span_id": self._parent_span_id} if self._parent_span_id else {}),
            **({"model_traceparent": self._model_traceparent} if self._model_traceparent else {}),
            "started_at": self._when.astimezone(UTC).isoformat(),
            "conversation": self._conversation,
        }

    def _content_payload(
        self, failed: str | None, status_code: int | None, latency: float, disconnected: bool
    ) -> dict[str, Any]:
        self._request = _json_object(self._raw_request)
        messages = self._request.get("messages" if self._api == "chat" else "input")
        if not isinstance(messages, (list, str)) or (
            self._api == "chat" and not isinstance(messages, list)
        ):
            raise ValueError("unrecordable history")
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
        raw_messages = self._request["messages" if self._api == "chat" else "input"]
        messages = raw_messages if isinstance(raw_messages, list) else [raw_messages]
        generation_id = self._id or observed.get("generation_id")
        if not generation_id and response:
            generation_id = response.get("id")
        return {
            **self._attribution(),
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
            **_usage_fields(usage),
            "latency_seconds": latency,
            "error_class": failed,
            "status_code": status_code,
            "client_disconnected": disconnected,
        }

    def _short_payload(
        self,
        failed: str | None,
        status_code: int | None,
        latency: float,
        disconnected: bool,
        *,
        parse: bool,
    ) -> dict[str, Any]:
        """The record without content; ``parse`` false reads only a small body for its usage."""
        found = dict(self._short_usage)
        if self._stream is not None:
            # A content stream whose request could not be recorded still read its usage.
            observed = self._stream.result()
            source = observed.get("response") if self._api == "responses" else observed
            if isinstance(source, dict):
                self._keep_usage(found, source)
            if observed.get("generation_id"):
                found.setdefault("id", observed["generation_id"])
        # A content record that fell back still holds its response in ``_response``.
        body_bytes = self._short_body or self._response
        if body_bytes and (parse or len(body_bytes) <= SMALL_PARSE_BYTES):
            try:
                body = _json_object(bytes(body_bytes))
            except (ValueError, UnicodeError, RecursionError):
                body = {}
            self._keep_usage(found, body)
        usage = _numbers(found.get("usage"))
        usage = usage if isinstance(usage, dict) else {}
        return {
            **self._attribution(),
            # A short record carries no history; the transcript still indexes the call.
            "messages": [],
            "request_format": self._api,
            "content_recorded": False,
            "method": self._method if _TOKEN.fullmatch(self._method) else "Other",
            "path": self._path[:_MAX_PATH_CHARS],
            "request_bytes": self._request_bytes,
            "response_bytes": self._response_bytes,
            "input_was_string": False,
            "tools": None,
            "parameters": {},
            "response": None,
            "response_complete": status_code is not None and not failed,
            "model": _identifier(found.get("model")),
            "upstream_provider": _identifier(found.get("provider")),
            "generation_id": self._id if _identifier(self._id) else _identifier(found.get("id")),
            "usage": usage,
            **_usage_fields(usage),
            "latency_seconds": latency,
            "error_class": failed,
            "status_code": status_code,
            "client_disconnected": disconnected,
        }
