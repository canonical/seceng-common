from io import BytesIO
from threading import Event
from unittest.mock import Mock

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceResponse
from temporalio.runtime import MetricBuffer, Runtime, TelemetryConfig

from seceng_common import heartbeat, temporal_runtime, tracing
from seceng_common.export_metrics import ExportCounts
from seceng_common.scrubber import Scrubber


def test_full_batch_queue_counts_eviction_once(monkeypatch):
    counts = ExportCounts()
    monkeypatch.setattr(tracing, "exports", counts)
    trace, exporter = tracing.local_tracing(
        "http://127.0.0.1:1/v1/traces",
        service_name="test",
        scrubber=Scrubber([]),
        allowed_names=frozenset({"step"}),
    )
    entered, release = Event(), Event()

    def receive(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        reply = BytesIO(b"")
        reply.status = 200
        return reply

    monkeypatch.setattr(exporter._opener, "open", receive)
    try:
        for _ in range(256):
            with trace.span("step", {}):
                pass
        assert entered.wait(5)
        for _ in range(2049):
            with trace.span("step", {}):
                pass
        assert counts.snapshot()["otlp"] == (0, 1)
        release.set()
        assert trace.force_flush(5000)
        assert counts.snapshot()["otlp"] == (2304, 1)
    finally:
        release.set()
        trace.shutdown()


def test_native_batch_export_receipts_and_temporal_counters(monkeypatch):
    counts = ExportCounts()
    for module in (tracing, heartbeat, temporal_runtime):
        monkeypatch.setattr(module, "exports", counts)
    trace, exporter = tracing.local_tracing(
        "http://127.0.0.1:1/v1/traces",
        service_name="test",
        scrubber=Scrubber([]),
        allowed_names=frozenset({"step"}),
    )
    receipt = ExportTraceServiceResponse()
    receipt.partial_success.rejected_spans = 1

    def send(body):
        for _ in range(2):
            with trace.span("step", {}):
                pass
        response = BytesIO(body)
        response.status = 200
        monkeypatch.setattr(exporter._opener, "open", lambda *a, **kw: response)
        assert trace.force_flush()

    try:
        send(receipt.SerializeToString())
        assert counts.snapshot()["otlp"] == (1, 1)
        buffer = MetricBuffer(100)
        runtime = Runtime(telemetry=TelemetryConfig(metrics=buffer))
        temporal_runtime.attach_export_counters(runtime)
        temporal_runtime.attach_export_counters(
            runtime
        )  # A reconnect on this meter is not a resend.
        send(b"")
        send(b"corrupt receipt")
        reporter = heartbeat.HeartbeatReporter(
            "http://localhost/api/v1/workers/heartbeat", "token", dict
        )
        monkeypatch.setattr(reporter._opener, "open", Mock(side_effect=OSError))
        assert not reporter.send_once()
        accepted = BytesIO(b'{"status":"accepted"}')
        accepted.status = 200
        monkeypatch.setattr(reporter._opener, "open", lambda *a, **kw: accepted)
        assert reporter.send_once()
        totals = {}
        for event in buffer.retrieve_updates():
            if not event.metric.name.startswith("vmp_telemetry_export_"):
                continue
            key = event.metric.name, event.attributes["exporter"]
            totals[key] = totals.get(key, 0) + event.value
        assert totals == {
            ("vmp_telemetry_export_sent_total", "otlp"): 3,
            ("vmp_telemetry_export_dropped_total", "otlp"): 3,
            ("vmp_telemetry_export_sent_total", "heartbeat"): 1,
            ("vmp_telemetry_export_dropped_total", "heartbeat"): 1,
        }
    finally:
        trace.shutdown()
    with trace.span("step", {}):
        pass
    assert counts.snapshot()["otlp"] == (3, 4)
