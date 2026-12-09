"""Only Temporal refusing DescribeTaskQueue leaves a queue's poll unchecked."""

import asyncio
import json
import logging
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest
from google.protobuf.timestamp_pb2 import Timestamp
from temporalio.api.taskqueue.v1 import PollerInfo
from temporalio.api.workflowservice.v1 import DescribeTaskQueueResponse
from temporalio.service import RPCError, RPCStatusCode

from seceng_common.health import LocalHealthReporter
from seceng_common.heartbeat import HeartbeatReporter
from seceng_common.temporal_health import ActivityTracker, observe_polls

QUEUE = "patch-pipeline-orchestrator"
NOW = datetime.now(UTC).replace(microsecond=0)


def _pollers(*identities: str) -> DescribeTaskQueueResponse:
    stamp = Timestamp()
    stamp.FromDatetime(NOW)
    return DescribeTaskQueueResponse(
        pollers=[PollerInfo(identity=name, last_access_time=stamp) for name in identities]
    )


class _Client:
    """A Temporal client whose DescribeTaskQueue answers from a script."""

    identity = "unit-0"
    namespace = "fixture"

    def __init__(self, *answers):
        self._answers = list(answers)
        self.workflow_service = self
        self.calls = []

    async def describe_task_queue(self, request, timeout):
        self.calls.append(request.task_queue_type)
        answer = self._answers.pop(0) if len(self._answers) > 1 else self._answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _refusal(status: RPCStatusCode) -> RPCError:
    return RPCError("fixture", status, b"")


def _observe(client, tracker, **kwargs):
    asyncio.run(observe_polls(client, tracker, QUEUE, **kwargs))


def test_a_refused_describe_leaves_the_poll_unchecked_and_logs_once(caplog):
    tracker = ActivityTracker()
    client = _Client(_refusal(RPCStatusCode.PERMISSION_DENIED))
    with caplog.at_level(logging.WARNING, logger="seceng_common.temporal_health"):
        _observe(client, tracker)
        _observe(client, tracker)
    assert tracker.snapshot()["unchecked_polls"] == [QUEUE]
    assert "last_polls" not in tracker.snapshot()
    (record,) = caplog.records
    assert record.getMessage() == "Task queue polls cannot be read; the queue poll is unchecked"
    assert record.__dict__["error.class"] == "RPCError" and not record.args


def test_an_answer_without_this_worker_records_nothing():
    tracker = ActivityTracker()
    _observe(_Client(_pollers("another-unit")), tracker)
    assert tracker.snapshot() == {"in_flight": 0, "last_error_class": None}


@pytest.mark.parametrize(
    "failure",
    [
        _refusal(RPCStatusCode.UNAVAILABLE),
        _refusal(RPCStatusCode.DEADLINE_EXCEEDED),
        _refusal(RPCStatusCode.UNAUTHENTICATED),
        _refusal(RPCStatusCode.INTERNAL),
        ConnectionError("fixture"),
        TimeoutError(),
    ],
)
def test_other_failures_raise_and_are_never_unchecked(failure):
    tracker = ActivityTracker()
    with pytest.raises(type(failure)):
        _observe(_Client(failure), tracker)
    assert "unchecked_polls" not in tracker.snapshot()


@pytest.mark.parametrize(
    "later",
    [_pollers("unit-0"), _pollers(), _refusal(RPCStatusCode.UNAVAILABLE)],
    ids=["polled", "no-poller", "unavailable"],
)
def test_any_later_answer_but_a_refusal_ends_the_unchecked_state(later):
    tracker = ActivityTracker()
    _observe(_Client(_refusal(RPCStatusCode.PERMISSION_DENIED)), tracker)
    with pytest.raises(RPCError) if isinstance(later, RPCError) else _nothing():
        _observe(_Client(later), tracker)
    assert "unchecked_polls" not in tracker.snapshot()


@contextmanager
def _nothing():
    yield


def test_every_task_type_must_show_a_poll():
    tracker = ActivityTracker()
    both = _Client(_pollers("unit-0"))
    _observe(both, tracker, task_types=("workflow", "activity"))
    assert len(both.calls) == 2 and tracker.snapshot()["last_polls"] == {QUEUE: NOW.isoformat()}

    tracker = ActivityTracker()
    _observe(_Client(_pollers("unit-0"), _pollers()), tracker, task_types=("workflow", "activity"))
    assert "last_polls" not in tracker.snapshot()
    with pytest.raises(ValueError):
        _observe(_Client(_pollers("unit-0")), tracker, task_types=())


def test_the_health_file_lists_it_and_the_heartbeat_leaves_it_out(tmp_path, monkeypatch):
    tracker = ActivityTracker()
    _observe(_Client(_refusal(RPCStatusCode.PERMISSION_DENIED)), tracker)

    def snapshot():
        return {"worker": "fixture", "preflight_ok": True, "dependencies": {}, **tracker.snapshot()}

    path = tmp_path / "worker-health.json"
    assert LocalHealthReporter(path, snapshot).write_once()
    assert json.loads(path.read_text())["unchecked_polls"] == [QUEUE]

    sent = []
    reporter = HeartbeatReporter("http://localhost:9/api/v1/workers/heartbeat", "fixture", snapshot)

    @contextmanager
    def open_request(request, timeout):
        sent.append(json.loads(request.data))
        yield type("Response", (), {"status": 200, "read": lambda *_: b'{"status":"accepted"}'})()

    monkeypatch.setattr(reporter._opener, "open", open_request)
    assert reporter.send_once()
    # The VMP API's heartbeat has no such field and refuses unknown ones.
    assert sent == [
        {
            "worker": "fixture",
            "preflight_ok": True,
            "dependencies": {},
            "in_flight": 0,
            "last_error_class": None,
            "expected_interval_seconds": 60,
        }
    ]


@pytest.mark.parametrize("unchecked", [["q"] * 33, "queue"])
def test_a_malformed_unchecked_list_is_never_written(tmp_path, unchecked):
    from seceng_common.health import write_health_file

    path = tmp_path / "worker-health.json"
    assert not write_health_file(
        path, preflight_ok=True, dependencies={}, unchecked_polls=unchecked
    )
    assert not path.exists()


def test_an_unchecked_queue_with_an_odd_name_is_written_as_other(tmp_path):
    from seceng_common.health import write_health_file

    path = tmp_path / "worker-health.json"
    assert write_health_file(
        path, preflight_ok=True, dependencies={}, unchecked_polls=["bad queue", 1, "q"]
    )
    assert json.loads(path.read_text())["unchecked_polls"] == ["Other", "q"]
