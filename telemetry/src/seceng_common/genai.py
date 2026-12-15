"""Content-free model call spans from the first durable execution handoff."""

from __future__ import annotations

import atexit
import logging
import math
import os
import re
import threading
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from seceng_common.schema import SCHEMA_VERSION
from seceng_common.trace_context import current_traceparent, valid_traceparent

if TYPE_CHECKING:
    from opentelemetry.trace import Tracer

    from seceng_common.scrubber import Scrubber
    from seceng_common.tracing import Tracing


model_call_parent = current_traceparent
logger = logging.getLogger(__name__)
_providers: dict[str, Tracing] = {}
_providers_lock = threading.Lock()


def _shared_tracing(endpoint: str, scrubber: Scrubber) -> Tracing:
    """One exporter per collector endpoint for the process, flushed at exit."""
    from seceng_common.tracing import local_tracing

    with _providers_lock:
        tracing = _providers.get(endpoint)
        if tracing is None:
            tracing, _ = local_tracing(
                endpoint,
                service_name="seceng-model-calls",
                scrubber=scrubber,
                allowed_names=frozenset({"gen_ai.client"}),
            )
            if not _providers:
                atexit.register(_shutdown_providers)
            _providers[endpoint] = tracing
        return tracing


def flush_model_call_spans(timeout: float = 1.0) -> bool:
    """Export queued model-call spans now; they are otherwise sent every few seconds."""
    with _providers_lock:
        providers = list(_providers.values())
    return all(t.force_flush(timeout_millis=round(timeout * 1000)) for t in providers)


def _shutdown_providers() -> None:
    with _providers_lock:
        providers = list(_providers.values())
        _providers.clear()
    for tracing in providers:
        tracing.shutdown(timeout=1.0)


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
        """Send the calls' spans; a span that cannot be queued is counted as dropped.

        Without the worker's tracer, one exporter per endpoint is shared for the
        process, so finishing a transcript never waits on a provider shutdown.
        """
        if not self.calls:
            return
        from seceng_common.export_metrics import exports
        from seceng_common.worker_io import current_worker_tracer

        try:
            tracer = current_worker_tracer()
            if tracer is not None:
                self.send(tracer)
            else:
                _shared_tracing(self.endpoint, scrubber).export_model_calls(self)
        except Exception:
            exports.observe("otlp", 0, len(self.calls))
            logger.warning("Model call spans could not be exported")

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
