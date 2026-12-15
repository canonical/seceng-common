"""Exercise activity tracking in real Temporal workers, including thread workers."""

import asyncio
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import pytest
from temporalio import activity, workflow
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import UnsandboxedWorkflowRunner, Worker

from seceng_common.temporal_health import ActivityTracker, last_poller_access, observe_polls


@workflow.defn
class HealthWorkflow:
    @workflow.run
    async def run(self) -> int:
        return await workflow.execute_activity(
            "health_activity", start_to_close_timeout=timedelta(seconds=10)
        )


@pytest.mark.parametrize("synchronous", [False, True])
def test_real_worker_counts_activities_without_changing_results(synchronous):
    cli = os.environ.get("SECENG_TEMPORAL_CLI")
    if not cli:
        if os.environ.get("CI"):
            pytest.fail("CI must set SECENG_TEMPORAL_CLI to a local Temporal CLI")
        pytest.skip("set SECENG_TEMPORAL_CLI to a local Temporal CLI")
    tracker = ActivityTracker()

    @activity.defn(name="health_activity")
    def sync_activity() -> int:
        return tracker.snapshot()["in_flight"]

    @activity.defn(name="health_activity")
    async def async_activity() -> int:
        return tracker.snapshot()["in_flight"]

    async def run():
        queue = "seceng-health-" + uuid.uuid4().hex
        with ThreadPoolExecutor(max_workers=1) as executor:
            async with (
                await WorkflowEnvironment.start_local(dev_server_existing_path=cli) as env,
                Worker(
                    env.client,
                    task_queue=queue,
                    workflows=[HealthWorkflow],
                    activities=[sync_activity if synchronous else async_activity],
                    activity_executor=executor,
                    workflow_runner=UnsandboxedWorkflowRunner(),
                    interceptors=[tracker],
                ),
            ):
                result = await env.client.execute_workflow(
                    HealthWorkflow.run, id="seceng-health-" + uuid.uuid4().hex, task_queue=queue
                )
                assert result == 1
                assert tracker.snapshot() == {"in_flight": 0, "last_error_class": None}
                access = await last_poller_access(env.client, queue)
                assert access is not None and access.utcoffset() is not None
                workflow_access = await last_poller_access(env.client, queue, task_type="workflow")
                assert workflow_access is not None and workflow_access.utcoffset() is not None
                tracker.record_poll(queue, access)
                assert tracker.snapshot()["last_polls"][queue] == access.isoformat()
                # A server that answers: the poll is checked, never unchecked.
                observed = ActivityTracker()
                await observe_polls(
                    env.client, observed, queue, task_types=("workflow", "activity")
                )
                recorded = datetime.fromisoformat(observed.snapshot()["last_polls"][queue])
                # Both pollers keep polling, so a later read is never older.
                assert recorded >= min(access, workflow_access)
                assert "unchecked_polls" not in observed.snapshot()

                class OtherClient:
                    identity = "a-different-worker"
                    namespace = env.client.namespace
                    workflow_service = env.client.workflow_service

                assert await last_poller_access(OtherClient(), queue) is None
                assert await last_poller_access(OtherClient(), queue, task_type="workflow") is None

    asyncio.run(run())
