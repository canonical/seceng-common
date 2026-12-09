"""Opt-in local Temporal check: interceptor changes only the worker-local argument."""

import asyncio
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from temporalio import activity, workflow
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Replayer, UnsandboxedWorkflowRunner, Worker

from seceng_common.scrubber import Scrubber
from seceng_common.temporal_tracing import StepTracingInterceptor
from seceng_common.tracing import Tracing


@activity.defn(name="agent_activity")
async def agent_activity(raw: str) -> str:
    return _activity_result(raw)


@activity.defn(name="agent_activity")
def synchronous_agent_activity(raw: str) -> str:
    return _activity_result(raw)


def _activity_result(raw: str) -> str:
    envelope = json.loads(raw)
    current = trace.get_current_span().get_span_context()
    return json.dumps(
        {"traceparent": envelope.get("traceparent"), "trace_id": f"{current.trace_id:032x}"}
    )


@workflow.defn
class TracedWorkflow:
    @workflow.run
    async def run(self, raw: str) -> str:
        return await workflow.execute_activity(
            "agent_activity", raw, start_to_close_timeout=timedelta(seconds=10)
        )


@pytest.mark.parametrize("synchronous", [False, True])
def test_real_temporal_history_is_unchanged(synchronous):
    cli = os.environ.get("SECENG_TEMPORAL_CLI")
    if not cli:
        if os.environ.get("CI"):
            pytest.fail("CI must set SECENG_TEMPORAL_CLI to a local Temporal CLI")
        pytest.skip("set SECENG_TEMPORAL_CLI to a local Temporal CLI")

    async def run():
        exporter = InMemorySpanExporter()
        provider = TracerProvider(
            resource=Resource({"service.name": "test"}), shutdown_on_exit=False
        )
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        tracing = Tracing(provider, Scrubber([]), allowed_names=frozenset({"activity.step"}))
        executor = ThreadPoolExecutor(max_workers=1)
        queue = "seceng-step-tracing-" + uuid.uuid4().hex
        raw = json.dumps(
            {
                "step_uid": str(uuid.uuid4()),
                "anchor_traceparent": "00-11111111111111111111111111111111-2222222222222222-01",
                "api_key": "private-token",
            }
        )
        try:
            async with await WorkflowEnvironment.start_local(dev_server_existing_path=cli) as env:
                async with Worker(
                    env.client,
                    task_queue=queue,
                    workflows=[TracedWorkflow],
                    activities=[synchronous_agent_activity if synchronous else agent_activity],
                    activity_executor=executor,
                    workflow_runner=UnsandboxedWorkflowRunner(),
                    interceptors=[
                        StepTracingInterceptor(
                            tracing, activity_types=frozenset({"agent_activity"})
                        )
                    ],
                ):
                    handle = await env.client.start_workflow(
                        TracedWorkflow.run,
                        raw,
                        id="seceng-trace-" + uuid.uuid4().hex,
                        task_queue=queue,
                    )
                    result = json.loads(await handle.result())
                    assert result["traceparent"].split("-")[1] == result["trace_id"]
                    history = await handle.fetch_history()
                scheduled = [
                    event
                    for event in history.events
                    if event.HasField("activity_task_scheduled_event_attributes")
                ]
                assert len(scheduled) == 1
                payloads = scheduled[0].activity_task_scheduled_event_attributes.input.payloads
                assert await env.client.data_converter.decode(payloads) == [raw]
                await Replayer(
                    workflows=[TracedWorkflow], workflow_runner=UnsandboxedWorkflowRunner()
                ).replay_workflow(history)
            (span,) = exporter.get_finished_spans()
            assert span.links[0].context.trace_id == int("11" * 16, 16)
            assert "private-token" not in span.to_json()
        finally:
            tracing.shutdown()
            executor.shutdown()

    asyncio.run(run())
