"""Activity accounting is exact under concurrency and never changes behavior."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from temporalio.worker import ActivityInboundInterceptor, ExecuteActivityInput

from seceng_common.temporal_health import ActivityTracker


def test_poll_history_uses_only_real_aware_timestamps_and_does_not_move_backwards():
    tracker = ActivityTracker()
    now = datetime.now(UTC)
    tracker.record_poll("queue", now)
    tracker.record_poll("queue", now - timedelta(minutes=1))
    assert tracker.snapshot()["last_polls"] == {"queue": now.isoformat()}
    with pytest.raises(ValueError):
        tracker.record_poll("queue", now.replace(tzinfo=None))
    # A name outside the shared grammar is recorded as Other, never raised into the poll loop.
    tracker.record_poll("private queue", now)
    assert tracker.snapshot()["last_polls"] == {"queue": now.isoformat(), "Other": now.isoformat()}


def _input(value):
    return ExecuteActivityInput(fn=lambda x: x, args=[value], executor=None, headers={})


def test_concurrent_success_failure_and_cancellation():
    tracker = ActivityTracker()
    entered = []
    release = None

    class Next(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            entered.append(input.args[0])
            await release.wait()
            if input.args[0] == "failure":
                raise ValueError("private text")
            return input.args[0]

    async def run():
        nonlocal release
        release = asyncio.Event()
        inbound = tracker.intercept_activity(Next(None))
        success = asyncio.create_task(inbound.execute_activity(_input("success")))
        failure = asyncio.create_task(inbound.execute_activity(_input("failure")))
        cancelled = asyncio.create_task(inbound.execute_activity(_input("cancelled")))
        await asyncio.sleep(0)
        assert tracker.snapshot() == {"in_flight": 3, "last_error_class": None}
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        assert tracker.snapshot() == {
            "in_flight": 2,
            "last_error_class": "CancelledError",
            "last_step_outcome": "cancelled",
        }
        release.set()
        assert await success == "success"
        with pytest.raises(ValueError, match="private text"):
            await failure
        assert tracker.snapshot() == {
            "in_flight": 0,
            "last_error_class": "ValueError",
            "last_step_outcome": "failure",
        }
        assert entered == ["success", "failure", "cancelled"]

    asyncio.run(run())


def test_unusual_exception_names_do_not_invalidate_a_heartbeat():
    tracker = ActivityTracker()
    unusual = type("bad error name", (Exception,), {})

    class Next(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            raise unusual("private")

    with pytest.raises(unusual):
        asyncio.run(tracker.intercept_activity(Next(None)).execute_activity(_input("test")))
    assert tracker.snapshot() == {
        "in_flight": 0,
        "last_error_class": "Other",
        "last_step_outcome": "failure",
    }


def test_recognized_status_is_preserved_across_control_results_and_bad_envelopes():
    class Next(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            return input.args[0]

    tracker = ActivityTracker()
    inbound = tracker.intercept_activity(Next(None))
    for status, result in [
        ("success", {"status": "success"}),
        ("failure", '{"status":"failure","error":"private"}'),
        ("needs_human_input", b'{"status":"needs_human_input"}'),
    ]:
        assert asyncio.run(inbound.execute_activity(_input(result))) == result
        assert tracker.snapshot()["last_step_outcome"] == status
        assert tracker.snapshot()["last_error_class"] is None
    for result in (
        "success",
        {"id": "private"},
        {"status": "private"},
        {"status": []},
        b"\xff",
        "{" * 5000,
    ):
        assert asyncio.run(inbound.execute_activity(_input(result))) == result
        assert tracker.snapshot()["last_step_outcome"] == "needs_human_input"
    control = ActivityTracker(step_activity_types=frozenset())
    asyncio.run(
        control.intercept_activity(Next(None)).execute_activity(_input({"status": "success"}))
    )
    assert "last_step_outcome" not in control.snapshot()


def _run(tracker, result=None, error=None):
    class Next(ActivityInboundInterceptor):
        async def execute_activity(self, input):
            if error is not None:
                raise error
            return result

    async def call():
        inbound = tracker.intercept_activity(Next(None))
        try:
            return await inbound.execute_activity(_input("step"))
        except BaseException as exc:
            return exc

    return asyncio.run(call())


def test_an_odd_error_class_or_queue_never_stops_the_health_file(tmp_path, caplog):
    """B9: one name outside the shared grammar used to stop every later write."""
    from seceng_common.health import LocalHealthReporter

    class _PrivateError(Exception):
        pass

    tracker = ActivityTracker()
    _run(tracker, error=_PrivateError("private text"))
    tracker.record_poll("_internal-queue", datetime.now(UTC))
    path = tmp_path / "worker-health.json"

    def snapshot():
        return {
            "preflight_ok": True,
            "dependencies": {},
            "task_queues": ["_internal-queue"],
            **tracker.snapshot(),
        }

    reporter = LocalHealthReporter(path, snapshot)
    assert reporter.write_once()
    import json

    report = json.loads(path.read_text())
    assert report["last_error_class"] == "Other"
    assert set(report["last_polls"]) == {"Other"} and report["task_queues"] == ["Other"]


def test_a_failing_health_file_is_logged_once_and_its_recovery_once(tmp_path, caplog):
    from seceng_common.health import LocalHealthReporter

    state = {"report": {"preflight_ok": "yes", "dependencies": {}}}
    reporter = LocalHealthReporter(tmp_path / "health.json", lambda: state["report"])
    with caplog.at_level("INFO", logger="seceng_common.health"):
        for _ in range(3):
            assert not reporter.write_once()
        state["report"] = {"preflight_ok": True, "dependencies": {}}
        assert reporter.write_once() and reporter.write_once()
    assert caplog.messages == [
        "Worker health file is not being updated",
        "Worker health file is being updated again",
    ]


def test_a_returned_failure_reports_its_code_as_the_error_class():
    """m20: agents return failures; their code is the only error class there is."""
    import json

    tracker = ActivityTracker()
    _run(tracker, result={"status": "failure", "error": {"code": "APPLY_PATCH_REJECTED"}})
    assert tracker.snapshot()["last_error_class"] == "APPLY_PATCH_REJECTED"
    assert tracker.snapshot()["last_step_outcome"] == "failure"
    _run(tracker, result=json.dumps({"status": "failure", "error": {"code": "bad code!"}}))
    assert tracker.snapshot()["last_error_class"] == "Other"
    _run(tracker, result={"status": "success", "error": {"code": "IGNORED"}})
    assert tracker.snapshot()["last_error_class"] is None
    _run(tracker, result={"status": "failure"})
    assert tracker.snapshot()["last_error_class"] is None
