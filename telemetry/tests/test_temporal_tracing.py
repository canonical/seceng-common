"""A tracing interceptor never changes workflow history or retries activities."""

import asyncio
import json
import uuid
from types import SimpleNamespace

import pytest
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from temporalio.worker import ActivityInboundInterceptor, ExecuteActivityInput

from seceng_common.scrubber import Scrubber
from seceng_common.temporal_tracing import StepTracingInterceptor
from seceng_common.tracing import Tracing


def _input(raw):
    return ExecuteActivityInput(fn=lambda x: x, args=[raw], executor=None, headers={})


def _interceptor(next, monkeypatch):
    exporter = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource({"service.name": "test"}), shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(provider, Scrubber([]), allowed_names=frozenset({"activity.step"}))
    monkeypatch.setattr(
        "seceng_common.temporal_tracing.activity.info",
        lambda: SimpleNamespace(activity_type="agent_activity"),
    )
    interceptor = StepTracingInterceptor(tracing, activity_types=frozenset({"agent_activity"}))
    return interceptor.intercept_activity(next), tracing, exporter


def test_activity_receives_a_local_traceparent_and_a_link(monkeypatch):
    seen = []

    class Next(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            seen.append((json.loads(input.args[0]), trace.get_current_span().get_span_context()))
            return "ok"

    inbound, tracing, exporter = _interceptor(Next(None), monkeypatch)
    uid = str(uuid.uuid4())
    anchor = "00-11111111111111111111111111111111-2222222222222222-01"
    raw = json.dumps({"step_uid": uid, "anchor_traceparent": anchor, "api_key": "private-token"})
    original = _input(raw)
    try:
        assert asyncio.run(inbound.execute_activity(original)) == "ok"
        assert original.args[0] == raw
        envelope, current = seen[0]
        assert envelope["traceparent"].split("-")[1] == f"{current.trace_id:032x}"
        (span,) = exporter.get_finished_spans()
        assert span.parent is None
        assert span.links[0].context.trace_id == int("11" * 16, 16)
        assert "private-token" not in span.to_json()
    finally:
        tracing.shutdown()


@pytest.mark.parametrize("raw", ["not-json", '{"step_uid":"x","step_uid":"y"}'])
def test_invalid_envelope_does_not_retry_a_failing_activity(monkeypatch, raw):
    seen = []

    class Next(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            seen.append(input.args[0])
            raise RuntimeError("activity failure")

    inbound, tracing, _ = _interceptor(Next(None), monkeypatch)
    try:
        with pytest.raises(RuntimeError, match="activity failure"):
            asyncio.run(inbound.execute_activity(_input(raw)))
        assert seen == [raw]
    finally:
        tracing.shutdown()


def test_valid_envelope_does_not_retry_a_failing_activity(monkeypatch):
    calls = []

    class Next(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            calls.append(input)
            raise ValueError("activity failure")

    inbound, tracing, exporter = _interceptor(Next(None), monkeypatch)
    try:
        with pytest.raises(ValueError, match="activity failure"):
            asyncio.run(
                inbound.execute_activity(_input(json.dumps({"step_uid": str(uuid.uuid4())})))
            )
        assert len(calls) == 1
        (span,) = exporter.get_finished_spans()
        assert span.status.description is None
        assert not span.events
    finally:
        tracing.shutdown()


def test_concurrent_activities_keep_their_trace_contexts_separate(monkeypatch):
    class Next(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            envelope = json.loads(input.args[0])
            await asyncio.sleep(0)
            current = trace.get_current_span().get_span_context()
            return envelope["traceparent"].split("-")[1], f"{current.trace_id:032x}"

    inbound, tracing, exporter = _interceptor(Next(None), monkeypatch)

    async def run():
        return await asyncio.gather(
            *(
                inbound.execute_activity(_input(json.dumps({"step_uid": str(uuid.uuid4())})))
                for _ in range(2)
            )
        )

    try:
        results = asyncio.run(run())
        assert all(envelope_id == context_id for envelope_id, context_id in results)
        assert results[0][0] != results[1][0]
        assert len(exporter.get_finished_spans()) == 2
    finally:
        tracing.shutdown()
