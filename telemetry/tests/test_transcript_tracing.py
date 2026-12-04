"""Transcript scopes can mirror content-free, failure-isolated trace spans."""

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from seceng_common.scrubber import Scrubber
from seceng_common.tracing import Tracing
from seceng_common.transcript.writer import TranscriptWriter


def test_nested_transcript_scopes_emit_filtered_traces(tmp_path):
    exporter = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(
        provider, Scrubber(["fixture-secret"]), allowed_names=frozenset({"outer", "inner"})
    )
    writer = TranscriptWriter(tmp_path / "transcript.gz", Scrubber(), {}, {}, tracing=tracing)
    with writer.span("outer", "AGENT", {"prompt": "private-prompt"}):
        with (
            pytest.raises(ValueError, match="fixture-secret"),
            writer.span("inner", "TOOL", {"prompt": "fixture-secret"}),
        ):
            raise ValueError("fixture-secret")
        with writer.span("private prompt", "TOOL"):
            pass
    assert writer.finish("ok")
    spans = {span.name: span for span in exporter.get_finished_spans()}
    assert set(spans) == {"outer", "inner"}
    assert spans["inner"].parent.span_id == spans["outer"].context.span_id
    assert spans["inner"].status.status_code is StatusCode.ERROR
    assert not spans["inner"].events
    rendered = " ".join(span.to_json() for span in spans.values())
    assert "private-prompt" not in rendered
    assert "fixture-secret" not in rendered
    assert tracing.shutdown()


@pytest.mark.parametrize("failure", ["create", "enter", "exit", "suppress"])
def test_broken_tracing_never_changes_operation_or_swallows_error(tmp_path, failure):
    class Scope:
        def __enter__(self):
            if failure == "enter":
                raise RuntimeError("private")

        def __exit__(self, *args):
            if failure == "exit":
                raise RuntimeError("private")
            return failure == "suppress"

    class BrokenTracing:
        def span(self, *args):
            if failure == "create":
                raise RuntimeError("private")
            return Scope()

    writer = TranscriptWriter(
        tmp_path / "transcript.gz", Scrubber(), {}, {}, tracing=BrokenTracing()
    )
    with writer.span("operation", "TOOL"):
        pass
    with pytest.raises(ValueError, match="business error"), writer.span("operation", "TOOL"):
        raise ValueError("business error")
    assert writer.finish("error")
