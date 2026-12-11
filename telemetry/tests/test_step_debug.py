import asyncio
import io
import json
import logging
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

from temporalio.testing import ActivityEnvironment

from seceng_common.operational_logging import install_operational_logging
from seceng_common.scrubber import Scrubber
from seceng_common.step_debug import record_debug_pickup


def test_only_vmps_live_answer_for_this_step_emits_queue_latency_during_concurrent_pickups():
    """VMP's authenticated pickup answer authorizes: its debug flag and the step it names.

    The dispatch is not consulted, so a renamed activity or a plain activity ID
    still gets its debug lines, and an answer that differs gets none.
    """
    root = logging.getLogger()
    original_handlers, original_level = root.handlers[:], root.level
    stream = io.StringIO()
    handler = install_operational_logging(
        Scrubber(), logger_names=set(), messages=set(), stream=stream, lines_per_second=10
    )
    ordinary_stream = io.StringIO()
    ordinary_handler = logging.StreamHandler(ordinary_stream)
    root.addHandler(ordinary_handler)
    ready = asyncio.Event()
    debug_id_step, debug_id_run = str(uuid4()), str(uuid4())
    plain_step, plain_run = str(uuid4()), str(uuid4())

    async def simulate(*, step, run, live, activity_id, activity_type, mismatch=False):
        env = ActivityEnvironment()
        env.info = replace(
            env.info,
            workflow_run_id=str(uuid4()),
            activity_type=activity_type,
            activity_id=activity_id,
            started_time=env.info.current_attempt_scheduled_time + timedelta(seconds=3),
        )
        response = {
            "step_uid": step,
            "run_id": run,
            "stage": "build",
            "debug": live,
            "input": {"prompt": "private input"},
            "api_key": "private credential",
        }

        async def pickup():
            await ready.wait()
            logging.getLogger("third.party").debug("private input")
            if mismatch:
                for key, wrong in [
                    ("step_uid", str(uuid4())),
                    ("run_id", "not-a-run-id"),
                    ("debug", "true"),
                ]:
                    record_debug_pickup(step, {**response, key: wrong})
                record_debug_pickup(step.upper(), {**response, "step_uid": step.upper()})
            else:
                record_debug_pickup(step, response)

        await env.run(pickup)

    async def run_all():
        tasks = [
            asyncio.create_task(
                simulate(
                    step=debug_id_step,
                    run=debug_id_run,
                    live=True,
                    activity_id=f"debug-{debug_id_run}-{debug_id_step}",
                    activity_type="build_activity",
                )
            ),
            # A plain activity ID of a renamed activity type: VMP's answer alone decides.
            asyncio.create_task(
                simulate(
                    step=plain_step,
                    run=plain_run,
                    live=True,
                    activity_id="1",
                    activity_type="renamed_build_activity",
                )
            ),
            asyncio.create_task(
                simulate(
                    step=str(uuid4()),
                    run=str(uuid4()),
                    live=False,
                    activity_id="2",
                    activity_type="build_activity",
                )
            ),
            asyncio.create_task(
                simulate(
                    step=str(uuid4()),
                    run=str(uuid4()),
                    live=True,
                    activity_id="3",
                    activity_type="build_activity",
                    mismatch=True,
                )
            ),
        ]
        await asyncio.sleep(0)
        ready.set()
        await asyncio.gather(*tasks)

    try:
        asyncio.run(run_all())
        record_debug_pickup(debug_id_step, {"debug": True})  # outside an activity
        assert root.level == logging.INFO
        assert ordinary_stream.getvalue() == ""
        handler.close()
        events = [json.loads(line) for line in stream.getvalue().splitlines()]
        for event in events:
            assert event.pop("timestamp")
        assert sorted(events, key=lambda event: event["vmp.step_uid"]) == sorted(
            (
                {
                    "level": "DEBUG",
                    "logger": "seceng.step_debug",
                    "message": "step activity queue wait",
                    "vmp.schema_version": "1",
                    "vmp.run_id": run,
                    "vmp.step_uid": step,
                    "duration_seconds": 3.0,
                }
                for step, run in ((debug_id_step, debug_id_run), (plain_step, plain_run))
            ),
            key=lambda event: event["vmp.step_uid"],
        )
        assert "private" not in stream.getvalue()
    finally:
        root.handlers[:] = original_handlers
        root.setLevel(original_level)
        handler.close()
        ordinary_handler.close()


def test_the_dispatch_rosters_are_gone():
    from seceng_common import step_debug

    assert not hasattr(step_debug, "debug_activity_id")
    assert not hasattr(step_debug, "_ACTIVITY")


def test_later_fixed_calls_follow_only_the_authorized_activity_and_expire(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    from opentelemetry.sdk.trace import TracerProvider

    from seceng_common.step_debug import log_step_debug, step_debug_scope
    from seceng_common.worker_io import carry_worker_io, command_span, worker_io_tracing

    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", logging.INFO)
    stream, other = io.StringIO(), io.StringIO()
    logger = logging.getLogger("example.worker")
    handler = install_operational_logging(
        Scrubber(),
        logger_names={logger.name},
        messages={"input loaded"},
        stream=stream,
        lines_per_second=20,
    )
    root.addHandler(logging.StreamHandler(other))
    provider = TracerProvider(shutdown_on_exit=False)
    tracer = provider.get_tracer("seceng-telemetry")
    enabled = str(uuid4())
    deferred = []

    async def simulate(uid):
        env = ActivityEnvironment()
        execution, run = str(uuid4()), str(uuid4())
        env.info = replace(
            env.info,
            workflow_run_id=execution,
            activity_type="build_activity",
            activity_id=f"debug-{run}-{uid}",
        )

        async def activity_body():
            with (
                step_debug_scope(),
                worker_io_tracing(tracer),
                tracer.start_as_current_span("step"),
            ):
                record_debug_pickup(
                    uid, {"debug": uid == enabled, "stage": "build", "run_id": run, "step_uid": uid}
                )
                await asyncio.sleep(0)

                def work():
                    with command_span(["git", "diff", "private-arg"]) as done:
                        log_step_debug(logger, "input loaded")
                        log_step_debug(logger, "private-message")
                        log_step_debug(logging.getLogger("third.party"), "input loaded")
                        done(0)

                deferred.append(carry_worker_io(work))
                with ThreadPoolExecutor(1) as pool:
                    pool.submit(carry_worker_io(work)).result()

        await env.run(activity_body)

    async def concurrent():
        await asyncio.gather(simulate(enabled), simulate(str(uuid4())))

    try:
        asyncio.run(concurrent())
        for late in deferred:
            late()
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert [r["message"] for r in records] == [
            "step activity queue wait",
            "input loaded",
            "Worker command finished",
        ]
        assert {r["vmp.step_uid"] for r in records} == {enabled}
        assert len({r["otel.trace_id"] for r in records}) == 1
        assert records[1]["span_id"] == records[2]["span_id"] != records[0]["span_id"]
        assert (
            root.level == logging.INFO
            and not other.getvalue()
            and "private" not in stream.getvalue()
        )
    finally:
        handler.close()
        provider.shutdown()
