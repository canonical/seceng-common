"""Content-free model call spans from the first durable execution handoff."""

from __future__ import annotations

import math
import os
import re
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from seceng_common.schema import SCHEMA_VERSION
from seceng_common.trace_context import valid_traceparent

if TYPE_CHECKING:
    from opentelemetry.trace import Tracer

    from seceng_common.scrubber import Scrubber


def model_call_parent() -> str | None:
    """Capture only the current span context before passing an observation to a thread."""
    try:
        from opentelemetry import trace

        parent = trace.get_current_span().get_span_context()
        if parent.is_valid:
            return f"00-{parent.trace_id:032x}-{parent.span_id:016x}-{int(parent.trace_flags):02x}"
    except Exception:
        pass
    return None


def model_response_failed(response: dict[str, Any] | None) -> bool:
    if response is None:
        return False
    choices = response.get("choices")
    return bool(
        response.get("error")
        or response.get("status") == "failed"
        or (
            isinstance(choices, list)
            and any(
                isinstance(choice, dict) and choice.get("finish_reason") == "error"
                for choice in choices
            )
        )
    )


def _public_labels(variable: str) -> frozenset[str]:
    raw = os.environ.get(variable, "")
    if len(raw) > 16384:
        return frozenset()
    values = frozenset(item.strip() for item in raw.split(",") if item.strip())
    if len(values) > 256 or any(
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/+-]{0,199}", item) for item in values
    ):
        return frozenset()
    return values


@dataclass(frozen=True)
class _Call:
    parent: str
    start_ns: int
    end_ns: int
    failed: bool
    attributes: dict[str, str | int]


class RecordedModelCalls:
    """Project only written call records. Never retain a request, response or error string."""

    def __init__(self, parent: str, endpoint: str):
        self.parent = parent
        self.endpoint = endpoint
        self.models = _public_labels("VMP_METRICS_MODEL_ALLOWLIST")
        self.roles = _public_labels("VMP_METRICS_ROLE_ALLOWLIST")
        self.calls: list[_Call] = []

    @classmethod
    def configured(cls, parent: object) -> RecordedModelCalls | None:
        endpoint = os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "").strip()
        valid = valid_traceparent(parent)
        return cls(valid, endpoint) if valid and endpoint else None

    def append(self, record: dict[str, Any], summary: dict[str, Any]) -> None:
        # The timestamp is the capture's completion time, even when asynchronous
        # journal recovery and OTel export occur much later.
        latency = summary.get("latency_seconds")
        if latency is None or not math.isfinite(latency):
            return
        ended = datetime.fromisoformat(summary["ts"]) - datetime(1970, 1, 1, tzinfo=UTC)
        end_ns = ((ended.days * 86400 + ended.seconds) * 1000000 + ended.microseconds) * 1000
        start_ns = end_ns - round(latency * 1000000000)
        if not 0 < start_ns <= end_ns < 2**63:
            return
        parameters = record.get("parameters") or record.get("request_parameters")
        model = parameters.get("model") if isinstance(parameters, dict) else None
        if not isinstance(model, str):
            model = record.get("requested_model")
        model = (
            model.strip().lower().removeprefix("openrouter/") if isinstance(model, str) else None
        )
        role = summary.get("role")
        attrs: dict[str, str | int] = {
            "vmp.schema_version": SCHEMA_VERSION,
            "gen_ai.request.model": model if model in self.models else "unknown",
            "llm.role": role if role in self.roles else "unknown",
            "llm.seq": summary["seq"],
        }
        for key in ("input_tokens", "output_tokens"):
            if summary.get(key) is not None:
                attrs[f"gen_ai.usage.{key}"] = summary[key]
        generation = summary.get("generation_id")
        if isinstance(generation, str) and re.fullmatch(
            r"gen-[0-9]{1,20}-[a-zA-Z0-9]{1,64}", generation
        ):
            attrs["gen_ai.response.id"] = generation
        parent = valid_traceparent(record.get("model_traceparent"))
        if not parent or parent.split("-")[1] != self.parent.split("-")[1]:
            parent = self.parent
        self.calls.append(_Call(parent, start_ns, end_ns, bool(record.get("error_class")), attrs))

    def export(self, scrubber: Scrubber) -> None:
        if not self.calls:
            return
        from seceng_common.tracing import local_tracing
        from seceng_common.worker_io import current_worker_tracer

        tracer = current_worker_tracer()
        if tracer is not None:
            self.send(tracer)
            return
        tracing, _ = local_tracing(
            self.endpoint,
            service_name="seceng-model-calls",
            scrubber=scrubber,
            allowed_names=frozenset({"gen_ai.client"}),
        )
        try:
            tracing.export_model_calls(self)
        finally:
            tracing.shutdown(timeout=1.0)

    def send(self, tracer: Tracer) -> None:
        from opentelemetry import context, trace
        from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

        for call in self.calls:
            with suppress(Exception):
                parent = TraceContextTextMapPropagator().extract(
                    {"traceparent": call.parent}, context=context.Context()
                )
                span = tracer.start_span(
                    "gen_ai.client",
                    context=parent,
                    kind=trace.SpanKind.CLIENT,
                    attributes=call.attributes,
                    start_time=call.start_ns,
                    record_exception=False,
                    set_status_on_exception=False,
                )
                try:
                    span.set_status(trace.StatusCode.ERROR if call.failed else trace.StatusCode.OK)
                finally:
                    span.end(end_time=call.end_ns)
