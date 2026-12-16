"""Best-effort heartbeats must not forward credentials or block workers."""

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from seceng_common.heartbeat import HeartbeatReporter

ENDPOINT = "http://localhost:9999/api/v1/workers/heartbeat"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://user:password@localhost/api/v1/workers/heartbeat",
        "http://localhost/api/v1/workers/heartbeat?token=leak",
        "https://localhost/other",
        "file:///api/v1/workers/heartbeat",
    ],
)
def test_rejects_unsafe_endpoint(endpoint):
    with pytest.raises(ValueError):
        HeartbeatReporter(endpoint, "dummy-token", lambda: {})


def test_send_is_best_effort_and_bounded(monkeypatch):
    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: {"worker": "fixture"})
    calls = []

    @contextmanager
    def open_request(request, timeout):
        calls.append((json.loads(request.data), request.get_header("Authorization"), timeout))
        yield type(
            "Response", (), {"status": 200, "read": lambda _self, _size: b'{"status":"accepted"}'}
        )()

    monkeypatch.setattr(reporter._opener, "open", open_request)
    assert reporter.send_once()
    assert calls == [
        ({"worker": "fixture", "expected_interval_seconds": 60}, "Bearer dummy-token", 15)
    ]
    assert reporter.counts() == (1, 0)
    reporter._max_body_bytes = 64
    reporter._snapshot = lambda: {"worker": "fixture", "task_queues": ["q" * 100]}
    assert not reporter.send_once()
    assert reporter.counts() == (1, 1)
    assert len(calls) == 1


def test_background_send_does_not_hold_up_stop(monkeypatch):
    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: {})
    entered = threading.Event()
    release = threading.Event()

    @contextmanager
    def slow_open(_request, timeout):
        entered.set()
        assert release.wait(timeout=5)
        yield type(
            "Response", (), {"status": 200, "read": lambda _self, _size: b'{"status":"accepted"}'}
        )()

    monkeypatch.setattr(reporter._opener, "open", slow_open)
    reporter.start()
    reporter.start()
    assert entered.wait(5)
    assert not reporter.stop(0)
    release.set()
    assert reporter.stop(5)
    assert reporter.counts() == (1, 0)


def test_redirect_cannot_send_the_credential_to_another_endpoint():
    seen = []

    class Target(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)

    class Redirect(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(307)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/capture")
            self.end_headers()

        def log_message(self, *_args):
            pass

    source = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True) for server in (source, target)
    ]
    for thread in threads:
        thread.start()
    try:
        reporter = HeartbeatReporter(
            f"http://127.0.0.1:{source.server_port}/api/v1/workers/heartbeat",
            "dummy-token",
            lambda: {},
        )
        assert not reporter.send_once()
        assert reporter.counts() == (0, 1)
        assert seen == []
    finally:
        for server in (source, target):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)


@pytest.mark.parametrize(
    "status,body",
    [
        (200, b""),
        (200, b"<html>proxy</html>"),
        (200, b'{"status":"other"}'),
        (200, b"x" * 4097),
        (204, b'{"status":"accepted"}'),
    ],
)
def test_unacknowledged_responses_never_count_as_success(monkeypatch, status, body):
    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: {})

    @contextmanager
    def open_request(_request, timeout):
        yield type("Response", (), {"status": status, "read": lambda _self, _size: body})()

    monkeypatch.setattr(reporter._opener, "open", open_request)
    assert not reporter.send_once()
    assert reporter.counts() == (0, 1)


def _accepting(calls):
    @contextmanager
    def open_request(request, timeout):
        calls.append(json.loads(request.data))
        yield type(
            "Response", (), {"status": 200, "read": lambda _self, _size: b'{"status":"accepted"}'}
        )()

    return open_request


def test_only_the_fields_vmp_accepts_are_sent_in_the_shape_it_requires(monkeypatch):
    snapshot = {
        "worker": "fixture",
        "unit": "fixture/0",
        "version": "1.2",
        "git_sha": "",
        "task_queues": ["queue", "_private-queue"],
        "last_polls": {"queue": "2026-01-01T00:00:00Z", "_private-queue": None},
        "in_flight": 2,
        "preflight_ok": True,
        "dependencies": {"temporal": True, "bad name": False},
        "last_error_class": "_PrivateError",
        "last_step_outcome": "success",
        "unchecked_polls": ["queue", "_private-queue", "queue"],
        "prompt": "private fixture content",
    }
    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: snapshot, interval_seconds=120.0)
    calls = []
    monkeypatch.setattr(reporter._opener, "open", _accepting(calls))
    assert reporter.send_once()
    assert calls == [
        {
            "worker": "fixture",
            "unit": "fixture/0",
            "version": "1.2",
            "git_sha": None,
            "task_queues": ["queue", "Other"],
            "unchecked_polls": ["Other", "queue"],
            "last_polls": {"queue": "2026-01-01T00:00:00+00:00", "Other": None},
            "in_flight": 2,
            "preflight_ok": True,
            "dependencies": {"temporal": True, "Other": False},
            "last_error_class": "Other",
            "last_step_outcome": "success",
            "expected_interval_seconds": 120,
        }
    ]


def test_a_queue_temporal_will_not_describe_reaches_vmp_until_it_can_be_read(monkeypatch):
    from seceng_common.temporal_health import ActivityTracker

    tracker = ActivityTracker()
    snapshot = {"worker": "fixture", "unit": "fixture/0", "preflight_ok": True}
    reporter = HeartbeatReporter(
        ENDPOINT, "dummy-token", lambda: {**snapshot, **tracker.snapshot()}
    )
    calls = []
    monkeypatch.setattr(reporter._opener, "open", _accepting(calls))
    assert tracker.record_poll_unchecked("queue")
    assert reporter.send_once()
    tracker.clear_poll_unchecked("queue")
    assert reporter.send_once()
    assert calls[0]["unchecked_polls"] == ["queue"]
    # Left out once readable: VMP takes an absent field as none and clears its record.
    assert "unchecked_polls" not in calls[1]


@pytest.mark.parametrize("unchecked", [["q"] * 33, "queue", {"queue": True}])
def test_an_unchecked_list_vmp_would_refuse_is_a_local_failure(monkeypatch, unchecked):
    reporter = HeartbeatReporter(
        ENDPOINT,
        "dummy-token",
        lambda: {"worker": "fixture", "unit": "fixture/0", "unchecked_polls": unchecked},
    )
    calls = []
    monkeypatch.setattr(reporter._opener, "open", _accepting(calls))
    assert not reporter.send_once()
    assert calls == [] and reporter.reachable() is not False


@pytest.mark.parametrize("interval", [0.5, 0, -1, float("inf"), True, 604801])
def test_the_interval_is_a_whole_number_of_seconds_vmp_accepts(interval):
    with pytest.raises(ValueError):
        HeartbeatReporter(ENDPOINT, "dummy-token", lambda: {}, interval_seconds=interval)


def test_local_failures_never_mark_vmp_unreachable(monkeypatch, caplog):
    from urllib.error import HTTPError

    state = {"snapshot": lambda: {"worker": "fixture"}}
    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: state["snapshot"]())
    answers = []

    @contextmanager
    def open_request(request, timeout):
        answer = answers.pop(0)
        if isinstance(answer, int):
            raise HTTPError(ENDPOINT, answer, "refused", {}, None)
        yield type("Response", (), {"status": 200, "read": lambda _self, _size: answer})()

    monkeypatch.setattr(reporter._opener, "open", open_request)
    answers.append(b'{"status":"accepted"}')
    assert reporter.send_once() and reporter.reachable() is True

    def broken():
        raise RuntimeError("private snapshot failure")

    state["snapshot"] = broken
    with caplog.at_level("WARNING", logger="seceng_common.heartbeat"):
        for _ in range(5):
            assert not reporter.send_once()
        assert reporter.reachable() is True
        state["snapshot"] = lambda: {"worker": "fixture", "in_flight": -1}
        assert not reporter.send_once()
        state["snapshot"] = lambda: {"worker": "fixture"}
        # Schema drift: VMP answers, so it is reachable, but the report is lost and counted.
        answers.extend([422] * 5)
        for _ in range(5):
            assert not reporter.send_once()
        assert reporter.reachable() is True
        assert reporter.local_failures == 11 and reporter.counts() == (1, 11)
        # Only VMP's failure to answer counts toward unreachable.
        answers.extend([503] * 3)
        for _ in range(3):
            assert not reporter.send_once()
        assert reporter.reachable() is False
    assert caplog.messages == [
        "Worker heartbeat could not be built",
        "VMP refused the worker heartbeat as malformed",
        "VMP did not acknowledge the worker heartbeat",
    ]
    assert "private snapshot failure" not in caplog.text


def test_an_api_without_the_heartbeat_route_costs_telemetry_not_readiness(monkeypatch, caplog):
    """Rolled back to an older API, workers lose only telemetry."""
    from urllib.error import HTTPError

    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: {"worker": "fixture"})

    @contextmanager
    def not_found(request, timeout):
        raise HTTPError(ENDPOINT, 404, "Not Found", {}, None)
        yield

    monkeypatch.setattr(reporter._opener, "open", not_found)
    with caplog.at_level("WARNING", logger="seceng_common.heartbeat"):
        for _ in range(5):
            assert not reporter.send_once()
    assert reporter.reachable() is True
    assert reporter.local_failures == 5
    assert caplog.messages == ["VMP does not serve worker heartbeats; this API predates them"]
