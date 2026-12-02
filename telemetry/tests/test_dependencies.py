"""The worker health token is sent only to its intended dependency probe."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from seceng_common.dependencies import DependencyProbe


@pytest.mark.parametrize(
    "endpoint,token",
    [
        ("https://example.invalid/api/v1/workers/heartbeat?x=1", "token"),
        ("https://user@example.invalid/api/v1/workers/heartbeat", "token"),
        ("https://example.invalid/elsewhere", "token"),
        ("https://example.invalid/api/v1/workers/heartbeat", "invalid\nheader"),
    ],
)
def test_invalid_endpoint_or_token_is_rejected(endpoint, token):
    with pytest.raises(ValueError):
        DependencyProbe(endpoint, token)


def test_probe_checks_each_dependency_and_does_not_follow_redirects():
    requests = []
    reply = {"status": 200, "body": b'{"database":false,"s3":true}', "location": ""}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, self.headers.get("Authorization")))
            self.send_response(reply["status"])
            if reply["location"]:
                self.send_header("Location", reply["location"])
            self.end_headers()
            self.wfile.write(reply["body"])

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}/api/v1/workers"
        probe = DependencyProbe(f"{base}/heartbeat", "fixture-token")
        assert probe.check() == {"database": False, "s3": True}
        assert requests == [("/api/v1/workers/dependencies", "Bearer fixture-token")]
        for body in (b'{"database":1,"s3":true}', b"{}", b"x" * 1025):
            reply["body"] = body
            assert probe.check() == {"database": False, "s3": False}
        reply.update(status=302, body=b"", location=f"{base}/other")
        before = len(requests)
        assert probe.check() == {"database": False, "s3": False}
        assert len(requests) == before + 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
