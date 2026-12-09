"""Opt-in, content-free OpenTelemetry spans for a local collector.

Nothing is installed globally: a worker builds its own provider with
:func:`local_tracing`. Callers must use fixed names and pass only identifiers
allowed by the operational schema. Only the SDK's public interfaces are used.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from opentelemetry import context, trace
from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceResponse
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, Span, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from seceng_common.export_metrics import exports
from seceng_common.genai import RecordedModelCalls
from seceng_common.schema import operational_attributes
from seceng_common.scrubber import Scrubber
from seceng_common.worker_io import worker_io_tracing

_SAFE_NAME = re.compile(r"[a-z][a-z0-9_. -]{0,99}\Z")
_SERVICE_NAME = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_UUID_ATTRIBUTES = frozenset({"vmp.job_id", "vmp.run_id", "vmp.step_uid", "vmp.wave_id"})
_ENUM_ATTRIBUTES = frozenset({"vmp.product", "vmp.pipeline", "vmp.env", "vmp.schema_version"})
_COUNT_ATTRIBUTES = frozenset(
    {"vmp.run_number", "vmp.occurrence", "vmp.attempt", "vmp.layer_index", "llm.seq"}
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


class LocalSpanExporter(SpanExporter):
    """Send bounded batches directly to a loopback OTLP/HTTP collector.

    Environment proxies, exporter headers, credentials and redirects are not
    consulted. The batch processor calls this on its own background thread.
    """

    def __init__(self, endpoint: str, *, timeout: float = 2.0) -> None:
        url = urlsplit(endpoint)
        try:
            host = ipaddress.ip_address(url.hostname or "")
            port = url.port
        except ValueError:
            raise ValueError("invalid collector address") from None
        if (
            url.scheme != "http"
            or not host.is_loopback
            or port is None
            or url.path != "/v1/traces"
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
            or not 0 < timeout <= 10
        ):
            raise ValueError("invalid collector address or timeout")
        self._endpoint = endpoint
        self._timeout = timeout
        self._opener = build_opener(ProxyHandler({}), _NoRedirect())
        self._lock = threading.Lock()
        self._failed_batches = 0
        exports.observe("otlp", 0, 0)

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            payload = encode_spans(spans).SerializeToString()
            request = Request(
                self._endpoint,
                data=payload,
                headers={"Content-Type": "application/x-protobuf"},
                method="POST",
            )
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    raise ValueError("collector rejected batch")
                data = response.read(65537)
                if len(data) > 65536:
                    raise ValueError("oversized collector receipt")
                rejected = ExportTraceServiceResponse.FromString(
                    data
                ).partial_success.rejected_spans
                if not 0 <= rejected <= len(spans):
                    raise ValueError("invalid collector receipt")
            exports.observe("otlp", len(spans) - rejected, rejected)
            return SpanExportResult.SUCCESS
        except Exception:
            with self._lock:
                self._failed_batches += 1
            exports.observe("otlp", 0, len(spans))
            return SpanExportResult.FAILURE

    def shutdown(self) -> None:
        pass

    @property
    def failed_batches(self) -> int:
        with self._lock:
            return self._failed_batches


class BoundedSpanProcessor(SpanProcessor):
    """Queue ended spans in a bounded queue and export them from one thread.

    A span that finds the queue full, or ends after shutdown, is counted as a
    dropped export, as is anything still queued when shutdown's budget runs out.
    """

    def __init__(
        self,
        exporter: SpanExporter,
        *,
        max_queue_size: int = 2048,
        max_export_batch_size: int = 256,
        schedule_delay: float = 5.0,
        shutdown_timeout: float = 5.0,
    ) -> None:
        self._exporter = exporter
        self._queue: deque[ReadableSpan] = deque()
        self._max_queue = max_queue_size
        self._batch = max_export_batch_size
        self._delay = schedule_delay
        self._shutdown_timeout = shutdown_timeout
        self._condition = threading.Condition()
        self._stopping = False
        self._flushes: list[threading.Event] = []
        self._thread = threading.Thread(target=self._run, name="telemetry-span-export", daemon=True)
        self._thread.start()

    def on_start(self, span: Span, parent_context: context.Context | None = None) -> None:
        pass

    def on_end(self, span: ReadableSpan) -> None:
        with self._condition:
            if self._stopping or len(self._queue) >= self._max_queue:
                exports.observe("otlp", 0, 1)
                return
            self._queue.append(span)
            if len(self._queue) >= self._batch:
                self._condition.notify()

    def _run(self) -> None:
        while True:
            with self._condition:
                if not (self._stopping or self._flushes or len(self._queue) >= self._batch):
                    self._condition.wait(self._delay)
                batch = [self._queue.popleft() for _ in range(min(self._batch, len(self._queue)))]
            if batch:
                try:
                    self._exporter.export(batch)
                except Exception:
                    exports.observe("otlp", 0, len(batch))
            with self._condition:
                if self._queue:
                    continue
                for flushed in self._flushes:
                    flushed.set()
                self._flushes.clear()
                if self._stopping:
                    return

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        flushed = threading.Event()
        with self._condition:
            if self._stopping:
                return not self._queue
            self._flushes.append(flushed)
            self._condition.notify()
        return flushed.wait(max(0, timeout_millis) / 1000)

    def shutdown(self) -> None:
        with self._condition:
            self._stopping = True
            self._condition.notify()
        self._thread.join(self._shutdown_timeout)
        with self._condition:
            lost = len(self._queue)
            self._queue.clear()
        if lost:
            exports.observe("otlp", 0, lost)
        with suppress(Exception):
            self._exporter.shutdown()


@dataclass(frozen=True)
class SpanIds:
    trace_id: str
    span_id: str
    traceparent: str


class Tracing:
    """Create short spans with allowlisted attributes and optional anchor links."""

    def __init__(
        self, provider: TracerProvider, scrubber: Scrubber, *, allowed_names: frozenset[str]
    ) -> None:
        if not allowed_names or any(not _SAFE_NAME.fullmatch(name) for name in allowed_names):
            raise ValueError("invalid span names")
        self._provider = provider
        self._tracer = provider.get_tracer("seceng-telemetry")
        self._scrubber = scrubber
        self._allowed_names = allowed_names
        self._shutdown_lock = threading.Lock()
        self._shutdown_thread: threading.Thread | None = None
        self._shutdown_failed = False

    def export_model_calls(self, calls: RecordedModelCalls) -> None:
        calls.send(self._tracer)

    def force_flush(self, timeout_millis: int = 1000) -> bool:
        try:
            return self._provider.force_flush(timeout_millis=timeout_millis)
        except Exception:
            return False

    def shutdown(self, timeout: float = 2.0) -> bool:
        """Start shutdown once and never wait longer than the caller's budget."""
        with self._shutdown_lock:
            if self._shutdown_thread is None:
                self._shutdown_thread = threading.Thread(
                    target=self._shutdown_safely, name="telemetry-shutdown", daemon=True
                )
                self._shutdown_thread.start()
            thread = self._shutdown_thread
        thread.join(max(0.0, timeout))
        return not thread.is_alive() and not self._shutdown_failed

    def _shutdown_safely(self) -> None:
        try:
            self._provider.shutdown()
        except Exception:
            # Uncaught thread exceptions would print arbitrary exception text.
            self._shutdown_failed = True

    @contextmanager
    def span(
        self,
        name: str,
        fields: dict[str, Any],
        *,
        new_trace: bool = False,
        anchor_traceparent: str | None = None,
        parent_traceparent: str | None = None,
    ) -> Iterator[SpanIds | None]:
        """Start a span without recording exception text, inputs, or outputs.

        A step sets new_trace and links its run's anchor; child spans inherit
        the active step context or a remote parent. Failure to create or finish
        a span is ignored.
        """
        span: trace.Span | None = None
        try:
            if name in self._allowed_names:
                attrs, _ = operational_attributes(fields, self._scrubber)
                # Narrow further than the general schema: free-form values can
                # contain content even when attached to an approved key.
                attrs = {
                    key: value
                    for key, value in attrs.items()
                    if (key in _UUID_ATTRIBUTES | _ENUM_ATTRIBUTES and isinstance(value, str))
                    or (key in _COUNT_ATTRIBUTES and type(value) is int and 0 <= value < 2**63)
                }
                links: list[trace.Link] = []
                if anchor_traceparent:
                    extracted = TraceContextTextMapPropagator().extract(
                        {"traceparent": anchor_traceparent}
                    )
                    anchor = trace.get_current_span(extracted).get_span_context()
                    if anchor.is_valid:
                        links.append(trace.Link(anchor))
                parent = None
                if new_trace:
                    parent = context.Context()
                elif parent_traceparent is not None:
                    parent = TraceContextTextMapPropagator().extract(
                        {"traceparent": parent_traceparent}, context=context.Context()
                    )
                span = self._tracer.start_span(
                    name,
                    context=parent,
                    attributes=attrs,
                    links=links,
                    record_exception=False,
                    set_status_on_exception=False,
                )
        except Exception:
            span = None

        if span is None:
            yield None
            return
        try:
            span_context = span.get_span_context()
            trace_id, span_id = f"{span_context.trace_id:032x}", f"{span_context.span_id:016x}"
            flags = int(span_context.trace_flags) & 0xFF
            ids = SpanIds(trace_id, span_id, f"00-{trace_id}-{span_id}-{flags:02x}")
            active = trace.use_span(
                span, end_on_exit=False, record_exception=False, set_status_on_exception=False
            )
            active.__enter__()
        except Exception:
            with suppress(Exception):
                span.end()
            yield None
            return
        try:
            with worker_io_tracing(self._tracer):
                yield ids
        except BaseException:
            with suppress(Exception):
                span.set_status(trace.StatusCode.ERROR)
            raise
        finally:
            with suppress(Exception):
                active.__exit__(None, None, None)
            with suppress(Exception):
                span.end()


def local_tracing(
    endpoint: str, *, service_name: str, scrubber: Scrubber, allowed_names: frozenset[str]
) -> tuple[Tracing, LocalSpanExporter]:
    """Build an isolated, always-sampled provider with a bounded async queue."""
    if not _SERVICE_NAME.fullmatch(service_name):
        raise ValueError("invalid service name")
    exporter = LocalSpanExporter(endpoint)
    provider = TracerProvider(
        resource=Resource({"service.name": service_name}),
        sampler=ALWAYS_ON,
        shutdown_on_exit=False,
    )
    tracing = Tracing(provider, scrubber, allowed_names=allowed_names)
    provider.add_span_processor(BoundedSpanProcessor(exporter))
    return tracing, exporter
