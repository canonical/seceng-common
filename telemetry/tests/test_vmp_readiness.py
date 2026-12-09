"""VMP-backed readiness is omitted when unconfigured and tolerates brief outages."""

import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from seceng_common.dependencies import DependencyProbe, vmp_dependencies
from seceng_common.heartbeat import HeartbeatReporter
from seceng_common.no_proxy import exempt_by_cidr, opener_for

ENDPOINT = "http://10.1.2.3:8000/api/v1/workers/heartbeat"


def test_unconfigured_vmp_checks_are_omitted():
    assert vmp_dependencies(None, None) == {}


def test_heartbeat_reachability_is_unknown_until_acknowledged_and_tolerates_one_drop(monkeypatch):
    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: {})
    outcomes = []

    @contextmanager
    def open_request(_request, timeout):
        if not outcomes.pop(0):
            raise OSError("unreachable")
        yield type(
            "Response", (), {"status": 200, "read": lambda _self, _size: b'{"status":"accepted"}'}
        )()

    monkeypatch.setattr(reporter._opener, "open", open_request)
    assert reporter.reachable() is None
    outcomes[:] = [False]
    reporter.send_once()
    assert reporter.reachable() is None and vmp_dependencies(reporter, None) == {}
    outcomes[:] = [True, False, False]
    for _ in range(3):
        reporter.send_once()
    assert reporter.reachable() is True
    outcomes[:] = [False]
    reporter.send_once()
    assert reporter.reachable() is False
    assert vmp_dependencies(reporter, None) == {"vmp_api": False}


def test_probe_keeps_vmp_answers_and_smooths_only_probe_failures():
    replies = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, body = replies.pop(0)
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_port}/api/v1/workers/heartbeat"
        probe = DependencyProbe(endpoint, "fixture-token")
        replies.append((503, b""))
        assert probe.dependencies() == {}
        replies.append((200, b'{"database":true,"s3":false}'))
        assert probe.dependencies() == {"database": True, "s3": False}
        replies.extend([(503, b""), (503, b"")])
        assert probe.dependencies() == {"database": True, "s3": False}
        assert probe.dependencies() == {"database": True, "s3": False}
        replies.append((503, b""))
        # An unreachable VMP says nothing about its database or S3: both are unknown again.
        assert probe.dependencies() == {}
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_cidr_no_proxy_bypasses_the_environment_proxy(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("NO_PROXY", "localhost, 10.0.0.0/8 ,bad/entry")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("http_proxy", raising=False)
    assert exempt_by_cidr(ENDPOINT)
    assert not exempt_by_cidr("http://192.168.1.1/api")
    assert not exempt_by_cidr("http://vmp.internal/api")

    def proxies(opener):
        # An empty ProxyHandler registers no protocol handler, so none remains.
        return [h.proxies for h in opener.handlers if hasattr(h, "proxies")]

    assert proxies(opener_for(ENDPOINT)) == []
    assert proxies(opener_for("http://192.168.1.1/api"))[0]["http"] == "http://proxy.invalid:3128"
    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: {})
    assert proxies(reporter._opener) == []
    probe = DependencyProbe(ENDPOINT, "dummy-token")
    assert proxies(probe._opener) == []


def test_every_vmp_request_shares_one_redirect_refusal():
    from seceng_common import dependencies, heartbeat, tracing, vmp_http

    for module in (dependencies, heartbeat, tracing):
        assert not hasattr(module, "_NoRedirect")
    probe = DependencyProbe(ENDPOINT, "dummy-token")
    reporter = HeartbeatReporter(ENDPOINT, "dummy-token", lambda: {})
    for opener in (probe._opener, reporter._opener):
        assert any(isinstance(handler, vmp_http.NoRedirect) for handler in opener.handlers)
