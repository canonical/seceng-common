"""Linked traces contain identifiers only and export off the caller's path."""

import threading
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.trace.v1.trace_pb2 import Status
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from seceng_common.scrubber import Scrubber
from seceng_common.tracing import LocalSpanExporter, Tracing, local_tracing
from seceng_common.transcript.writer import TranscriptWriter
from seceng_common.worker_io import command_span, fixed_operation, worker_io_tracing


def test_step_trace_links_anchor_and_children_without_recording_exception_content():
    exporter = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource({"service.name": "test"}), shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(
        provider, Scrubber(["fixture-secret"]), allowed_names=frozenset({"run", "step", "call"})
    )
    with tracing.span("run", {"vmp.product": "cppa"}, new_trace=True) as anchor:
        assert anchor is not None
        with tracing.span(
            "step",
            {
                "vmp.product": "cppa",
                "vmp.package": "private-package",
                "prompt": "private-prompt",
                "llm.model_id": "private-model-content",
            },
            new_trace=True,
            anchor_traceparent=anchor.traceparent,
        ) as step:
            assert step is not None
            with pytest.raises(RuntimeError), tracing.span("call", {"vmp.product": "cppa"}) as call:
                assert call is not None
                raise RuntimeError("fixture-secret private-prompt")
            with tracing.span("private prompt", {}) as unapproved:
                assert unapproved is None
    spans = {span.name: span for span in exporter.get_finished_spans()}
    assert set(spans) == {"run", "step", "call"}
    assert step.trace_id != anchor.trace_id
    assert spans["step"].parent is None
    assert spans["step"].links[0].context.trace_id == int(anchor.trace_id, 16)
    assert spans["call"].parent.span_id == int(step.span_id, 16)
    assert spans["call"].status.status_code is StatusCode.ERROR
    assert spans["call"].status.description is None
    assert not spans["call"].events
    rendered = " ".join(span.to_json() for span in spans.values())
    assert "private-package" not in rendered
    assert "private-prompt" not in rendered
    assert "private-model-content" not in rendered
    assert "fixture-secret" not in rendered
    assert tracing.shutdown()


def test_exporter_rejects_nonlocal_destinations():
    for endpoint in (
        "https://127.0.0.1:4318/v1/traces",
        "http://example.test:4318/v1/traces",
        "http://127.0.0.1:4318/v1/traces?secret=x",
        "http://name:secret@127.0.0.1:4318/v1/traces",
    ):
        with pytest.raises(ValueError):
            LocalSpanExporter(endpoint)


def test_failed_span_context_does_not_change_the_callers_behavior():
    class BrokenSpan:
        def get_span_context(self):
            raise RuntimeError("fixture-private")

        def end(self):
            raise RuntimeError("fixture-private")

    class BrokenTracer:
        def start_span(self, *args, **kwargs):
            return BrokenSpan()

    class BrokenProvider:
        def get_tracer(self, name):
            return BrokenTracer()

    tracing = Tracing(BrokenProvider(), Scrubber([]), allowed_names=frozenset({"step"}))
    with tracing.span("step", {}) as span:
        assert span is None
    with pytest.raises(ValueError, match="caller error"), tracing.span("step", {}):
        raise ValueError("caller error")


def test_failed_shutdown_does_not_print_exception_content(capsys):
    class BrokenProvider:
        def get_tracer(self, name):
            return object()

        def shutdown(self):
            raise RuntimeError("fixture-private-shutdown")

    tracing = Tracing(BrokenProvider(), Scrubber([]), allowed_names=frozenset({"step"}))
    assert not tracing.shutdown()
    assert "fixture-private" not in capsys.readouterr().err


def test_exporter_never_follows_collector_redirects():
    seen: list[str] = []

    class Destination(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append("destination")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    destination = ThreadingHTTPServer(("127.0.0.1", 0), Destination)

    class Redirect(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(307)
            self.send_header("Location", f"http://127.0.0.1:{destination.server_port}/v1/traces")
            self.end_headers()

        def log_message(self, *args):
            pass

    redirect = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True)
        for server in (destination, redirect)
    ]
    for thread in threads:
        thread.start()
    try:
        exporter = LocalSpanExporter(f"http://127.0.0.1:{redirect.server_port}/v1/traces")
        assert exporter.export([]).name == "FAILURE"
        assert exporter.failed_batches == 1
        assert seen == []
    finally:
        for server in (destination, redirect):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join()


@pytest.fixture
def otlp_receiver():
    bodies: list[bytes] = []
    headers: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            headers.append(dict(self.headers))
            bodies.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/v1/traces", bodies, headers
        finally:
            server.shutdown()
            thread.join()


def test_real_otlp_batch_omits_environment_headers_and_private_content(monkeypatch, otlp_receiver):
    endpoint, bodies, headers = otlp_receiver
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=fixture-private-token")
    monkeypatch.setenv("OTEL_RESOURCE_ATTRIBUTES", "secret=fixture-private-resource")
    tracing, exporter = local_tracing(
        endpoint,
        service_name="test-worker",
        scrubber=Scrubber([]),
        allowed_names=frozenset({"step"}),
    )
    try:
        with tracing.span("step", {"prompt": "fixture-private-prompt"}, new_trace=True):
            pass
        assert tracing.force_flush(5000)
        assert exporter.failed_batches == 0
        assert len(bodies) == 1
        request = ExportTraceServiceRequest.FromString(bodies[0])
        assert request.resource_spans[0].scope_spans[0].spans[0].name == "step"
        assert b"fixture-private" not in bodies[0]
        assert "Authorization" not in headers[0]
    finally:
        tracing.shutdown()


def test_supplied_worker_tracer_keeps_fixed_operations_and_their_children_content_free(
    otlp_receiver,
):
    endpoint, bodies, _ = otlp_receiver
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(LocalSpanExporter(endpoint)))
    try:
        with worker_io_tracing(provider.get_tracer("seceng-telemetry")):
            names = frozenset({"assessment"})
            with (
                fixed_operation("assessment", allowed_names=names),
                command_span(["/private/bin/git", "diff", "private-arg"]) as done,
            ):
                done(0)
            with pytest.raises(ValueError), fixed_operation("assessment", allowed_names=names):
                raise ValueError("private-exception")
            with fixed_operation("private-name", allowed_names=names):
                pass
    finally:
        provider.shutdown()
    spans = [
        span
        for body in bodies
        for resource in ExportTraceServiceRequest.FromString(body).resource_spans
        for scope in resource.scope_spans
        for span in scope.spans
    ]
    child, success, failure = spans
    assert failure.name == success.name == "assessment" and child.name == "exec git"
    assert child.parent_span_id == success.span_id and child.trace_id == success.trace_id
    assert [s.status.code for s in spans] == [
        Status.STATUS_CODE_OK,
        Status.STATUS_CODE_OK,
        Status.STATUS_CODE_ERROR,
    ]
    assert all(not s.events and not s.status.message for s in spans)
    assert all(
        {a.key: a.value.string_value for a in s.attributes}["vmp.schema_version"] == "1"
        for s in spans
    )
    assert not any(b"private" in body or b"process.command_args" in body for body in bodies)


@pytest.mark.parametrize("supplied_tracer", [False, True], ids=["standalone", "worker-tracer"])
def test_recorded_model_calls_send_only_versioned_operational_attributes(
    otlp_receiver, monkeypatch, tmp_path, supplied_tracer
):
    endpoint, bodies, _ = otlp_receiver
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint)
    monkeypatch.setenv("VMP_METRICS_MODEL_ALLOWLIST", "fixture/model")
    monkeypatch.setenv("VMP_METRICS_ROLE_ALLOWLIST", "reviewer")
    parent = "00-11111111111111111111111111111111-2222222222222222-01"
    with ExitStack() as stack:
        if supplied_tracer:
            provider = TracerProvider(
                resource=Resource({"service.name": "fixture-worker"}), shutdown_on_exit=False
            )
            stack.callback(provider.shutdown)
            provider.add_span_processor(SimpleSpanProcessor(LocalSpanExporter(endpoint)))
            stack.enter_context(worker_io_tracing(provider.get_tracer("seceng-telemetry")))
        writer = TranscriptWriter(
            tmp_path / "transcript.gz", Scrubber(), {}, {}, traceparent=parent
        )
        call = {
            "conversation": "fixture-private-thread",
            "messages": [{"role": "user", "content": "fixture-private-prompt"}],
            "role": "reviewer",
            "parameters": {"model": "openrouter/fixture/model"},
            "generation_id": "gen-123-fixture",
            "input_tokens": 12,
            "output_tokens": 4,
            "response": {"content": "fixture-private-answer"},
            "latency_seconds": 0.5,
            "vmp.schema_version": "fixture-private-forged-version",
        }
        assert writer.emit("llm_call", call) == 1
        assert (
            writer.emit(
                "llm_call",
                {
                    **call,
                    "role": "fixture-private-role",
                    "parameters": {"model": "fixture-private-model"},
                    "generation_id": "fixture-private-id",
                    "response": None,
                    "error_class": "FixtureError",
                    "error_message": "fixture-private-error",
                },
            )
            == 2
        )
        assert writer.finish("failure")
        # Standalone exports share one provider per endpoint and send in the background.
        from seceng_common.genai import flush_model_call_spans

        assert flush_model_call_spans(5.0)

    resources = [
        resource
        for body in bodies
        for resource in ExportTraceServiceRequest.FromString(body).resource_spans
    ]
    assert {
        attr.value.string_value
        for resource in resources
        for attr in resource.resource.attributes
        if attr.key == "service.name"
    } == {"fixture-worker" if supplied_tracer else "seceng-model-calls"}
    scopes = [scope for resource in resources for scope in resource.scope_spans]
    assert {scope.scope.name for scope in scopes} == {"seceng-telemetry"}
    spans = [span for scope in scopes for span in scope.spans]
    assert [span.name for span in spans] == ["gen_ai.client", "gen_ai.client"]
    assert [span.status.code for span in spans] == [Status.STATUS_CODE_OK, Status.STATUS_CODE_ERROR]
    attrs = [
        {a.key: getattr(a.value, a.value.WhichOneof("value")) for a in span.attributes}
        for span in spans
    ]
    common = {
        "vmp.schema_version": "1",
        "gen_ai.usage.input_tokens": 12,
        "gen_ai.usage.output_tokens": 4,
    }
    assert attrs == [
        {
            **common,
            "gen_ai.request.model": "fixture/model",
            "llm.role": "reviewer",
            "llm.seq": 1,
            "gen_ai.response.id": "gen-123-fixture",
        },
        {**common, "gen_ai.request.model": "unknown", "llm.role": "unknown", "llm.seq": 2},
    ]
    assert all(not span.events and not span.status.message for span in spans)
    assert not any(b"fixture-private" in body for body in bodies)


def test_the_bounded_processor_counts_spans_it_cannot_queue_or_send():
    from seceng_common.export_metrics import exports
    from seceng_common.tracing import BoundedSpanProcessor

    class Slow(InMemorySpanExporter):
        pass

    def lost():
        return (exports.snapshot().get("otlp") or [0, 0])[1]

    exporter = Slow()
    processor = BoundedSpanProcessor(exporter, max_queue_size=2, schedule_delay=60)
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(processor)
    tracer = provider.get_tracer("fixture")
    before = lost()
    for _ in range(3):
        tracer.start_span("fixture").end()
    assert lost() == before + 1
    assert processor.force_flush(5000) and len(exporter.get_finished_spans()) == 2
    provider.shutdown()
    tracer.start_span("late").end()
    assert lost() == before + 2


def test_model_call_export_failure_is_counted(monkeypatch, tmp_path):
    from seceng_common.export_metrics import exports

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://192.0.2.1:4318/v1/traces")
    before = (exports.snapshot().get("otlp") or [0, 0])[1]
    parent = "00-11111111111111111111111111111111-2222222222222222-01"
    writer = TranscriptWriter(tmp_path / "t.gz", Scrubber(), {}, {}, traceparent=parent)
    writer.emit("llm_call", {"conversation": "c", "messages": [], "latency_seconds": 0.1})
    assert writer.finish("success")
    assert (exports.snapshot().get("otlp") or [0, 0])[1] == before + 1
