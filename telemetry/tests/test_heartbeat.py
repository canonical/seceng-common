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
    assert calls == [({"worker": "fixture"}, "Bearer dummy-token", 5)]
    assert reporter.counts() == (1, 0)
    reporter._snapshot = lambda: {"content": "x" * 20000}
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
