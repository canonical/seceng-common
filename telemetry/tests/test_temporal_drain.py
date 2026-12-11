"""A stop signal drains a real Temporal worker: running activities finish, none is cut."""

import asyncio
import os
import signal
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from temporalio import activity, workflow
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import UnsandboxedWorkflowRunner, Worker

from seceng_common.temporal_drain import drain_requested, run_until_drained


@workflow.defn
class SandboxWorkflow:
    @workflow.run
    async def run(self, name: str) -> str:
        return await workflow.execute_activity(
            "sandbox_activity",
            name,
            start_to_close_timeout=timedelta(seconds=60),
            heartbeat_timeout=timedelta(seconds=5),
        )


def _cli() -> str:
    cli = os.environ.get("SECENG_TEMPORAL_CLI")
    if not cli:
        if os.environ.get("CI"):
            pytest.fail("CI must set SECENG_TEMPORAL_CLI to a local Temporal CLI")
        pytest.skip("set SECENG_TEMPORAL_CLI to a local Temporal CLI")
    return cli


def test_a_stop_signal_lets_the_running_activity_finish_and_takes_no_new_task():
    cli = _cli()
    started = {"first": threading.Event(), "second": threading.Event()}
    release = threading.Event()
    cancelled = []

    # A synchronous activity on a thread, heartbeating as the sandbox agents do: the
    # SDK would deliver a cancel through its heartbeat.
    @activity.defn(name="sandbox_activity")
    def sandbox_activity(name: str) -> str:
        started[name].set()
        while not release.is_set():
            activity.heartbeat()
            if activity.is_cancelled():
                cancelled.append(name)
                raise RuntimeError("sandbox cut")
            time.sleep(0.05)
        return f"{name} finished"

    async def run() -> None:
        queue = "seceng-drain-" + uuid.uuid4().hex
        loop = asyncio.get_running_loop()

        def worker(executor: ThreadPoolExecutor) -> Worker:
            return Worker(
                env.client,
                task_queue=queue,
                workflows=[SandboxWorkflow],
                activities=[sandbox_activity],
                activity_executor=executor,
                workflow_runner=UnsandboxedWorkflowRunner(),
                graceful_shutdown_timeout=timedelta(seconds=60),
            )

        async with await WorkflowEnvironment.start_local(dev_server_existing_path=cli) as env:
            with ThreadPoolExecutor(max_workers=4) as executor:
                draining = worker(executor)
                with drain_requested() as requested:
                    serving = asyncio.ensure_future(run_until_drained(draining, requested))
                    first = await env.client.start_workflow(
                        SandboxWorkflow.run, "first", id=f"{queue}-1", task_queue=queue
                    )
                    assert await loop.run_in_executor(None, started["first"].wait, 30)
                    # The systemd stop of a restart or a key change.
                    os.kill(os.getpid(), signal.SIGTERM)
                    await asyncio.sleep(1)
                    second = await env.client.start_workflow(
                        SandboxWorkflow.run, "second", id=f"{queue}-2", task_queue=queue
                    )
                    await asyncio.sleep(2)
                    # Draining: the running activity goes on, and no new one is taken.
                    assert not serving.done()
                    assert not started["second"].is_set()
                    release.set()
                    assert await asyncio.wait_for(serving, 30) is True
                assert cancelled == []
                # The restarted worker serves what the draining one left.
                async with worker(executor):
                    assert await first.result() == "first finished"
                    assert await second.result() == "second finished"

    asyncio.run(run())


def test_a_worker_that_stops_on_its_own_is_not_drained():
    class Stopped:
        def config(self):
            return {"graceful_shutdown_timeout": timedelta(seconds=1)}

        async def run(self):
            return None

        async def shutdown(self):
            raise AssertionError("a stopped worker is not drained")

    async def run() -> bool:
        with drain_requested() as requested:
            return await run_until_drained(Stopped(), requested)

    assert asyncio.run(run()) is False


def test_a_worker_without_a_graceful_timeout_says_a_drain_cuts_its_activities(caplog):
    class Immediate:
        def config(self):
            return {}

        async def run(self):
            return None

        async def shutdown(self):
            return None

    async def run() -> bool:
        with drain_requested() as requested:
            return await run_until_drained(Immediate(), requested)

    with caplog.at_level("WARNING"):
        asyncio.run(run())
    assert [record.getMessage() for record in caplog.records] == [
        "Worker has no graceful shutdown timeout; a drain cancels its activities"
    ]


def test_the_signal_handlers_are_restored():
    async def run() -> None:
        loop = asyncio.get_running_loop()
        with drain_requested():
            pass
        assert loop.remove_signal_handler(signal.SIGTERM) is False

    asyncio.run(run())
