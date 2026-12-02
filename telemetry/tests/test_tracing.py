"""Linked traces contain identifiers only and export off the caller's path."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from seceng_common.scrubber import Scrubber
from seceng_common.tracing import LocalSpanExporter, Tracing, local_tracing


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


def test_real_otlp_batch_omits_environment_headers_and_private_content(monkeypatch):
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

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=fixture-private-token")
    monkeypatch.setenv("OTEL_RESOURCE_ATTRIBUTES", "secret=fixture-private-resource")
    tracing, exporter = local_tracing(
        f"http://127.0.0.1:{server.server_port}/v1/traces",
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
        server.shutdown()
        server.server_close()
        thread.join()
