import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from seceng_common.scrubber import Scrubber
from seceng_common.tracing import Tracing
from seceng_common.worker_io import (
    carry_worker_io,
    command_span,
    http_span,
    trace_httpx_client,
    trace_s3_client,
    traced_run,
)


def test_real_http_redirects_and_command_failures_get_one_span_each(tmp_path):
    import httpx

    exporter = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(provider, Scrubber([]), allowed_names=frozenset({"activity.step"}))
    calls = []

    def serve(request):
        calls.append(request.url.path)
        if len(calls) == 1:
            return httpx.Response(302, headers={"Location": "/api/v1/models?token=private-value"})
        return httpx.Response(200, text="private-response")

    with httpx.Client(transport=httpx.MockTransport(serve), follow_redirects=True) as client:
        trace_httpx_client(trace_httpx_client(client))
        with tracing.span("activity.step", {}):
            assert client.get("https://fixture.test/private-value").text == "private-response"
            with pytest.raises(subprocess.CalledProcessError):
                traced_run(["git", "private-value"], cwd=tmp_path, capture_output=True, check=True)
    spans = exporter.get_finished_spans()
    assert [s.name for s in spans] == ["http.request", "http.request", "exec git", "activity.step"]
    assert [s.attributes["http.response.status_code"] for s in spans[:2]] == [302, 200]
    assert "url.path" not in spans[0].attributes
    assert spans[1].attributes["url.path"] == "/api/v1/models"
    assert spans[2].attributes["process.exit.code"] != 0
    assert all("private-" not in s.to_json() for s in spans)
    assert tracing.shutdown()


def test_s3_wire_attempt_includes_neither_object_nor_bucket(monkeypatch):
    boto3 = pytest.importorskip("boto3")
    from botocore.awsrequest import AWSResponse
    from botocore.config import Config

    client = boto3.client(
        "s3",
        endpoint_url="http://localhost:1",
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name="us-east-1",
        config=Config(retries={"total_max_attempts": 2}),
    )
    codes = iter((503, 200))

    class Empty:
        def stream(self, **_kwargs):
            return iter(())

    monkeypatch.setattr(
        client._endpoint.http_session,
        "send",
        lambda request: AWSResponse(request.url, next(codes), {}, Empty()),
    )
    exporter = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(provider, Scrubber([]), allowed_names=frozenset({"activity.step"}))
    try:
        with tracing.span("activity.step", {}):
            trace_s3_client(trace_s3_client(client)).head_object(
                Bucket="private-bucket", Key="private-object"
            )
        spans = exporter.get_finished_spans()
        assert [s.attributes["http.response.status_code"] for s in spans[:-1]] == [503, 200]
        assert all(s.attributes["url.path"] == "/{bucket}/{key}" for s in spans[:-1])
        assert all("private-" not in s.to_json() for s in spans)
    finally:
        client.close()
        tracing.shutdown()


def test_only_authorized_same_trace_callback_inherits_http_child():
    import httpx

    exporter = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(provider, Scrubber(), allowed_names=frozenset({"step"}))
    seen = []

    def receive(request):
        seen.append(request.headers.get("traceparent"))
        return httpx.Response(204)

    with (
        httpx.Client(transport=httpx.MockTransport(receive)) as client,
        tracing.span("step", {}) as step,
    ):
        trace_httpx_client(client)
        path = "https://fixture/api/v1/pipeline/steps/private/input?secret=private"
        headers = {"Authorization": "Bearer fixture", "traceparent": step.traceparent}
        client.get(path, headers=headers)
        client.get(path)
        client.get("https://other/signed-private?x=private")
        other = "00-" + "ab" * 16 + "-" + "cd" * 8 + "-01"
        client.get(path, headers={**headers, "traceparent": other})
    child = exporter.get_finished_spans()[0]
    flags = int(child.context.trace_flags)
    assert seen == [
        f"00-{step.trace_id}-{child.context.span_id:016x}-{flags:02x}",
        None,
        None,
        other,
    ]
    assert child.parent.span_id == int(step.span_id, 16)
    assert not any("private" in span.to_json() for span in exporter.get_finished_spans())
    assert tracing.shutdown()


def test_worker_operations_belong_to_the_invocation_that_started_them():
    exporter = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(provider, Scrubber([]), allowed_names=frozenset({"activity.step"}))
    unrelated = ContextVar("unrelated", default=None)
    secret = "private-fixture"

    def invoke():
        with (
            tracing.span("activity.step", {}, new_trace=True) as step,
            ThreadPoolExecutor(1) as pool,
        ):
            unrelated.set(secret)

            def work():
                assert unrelated.get() is None
                with http_span(
                    "GET", f"https://{secret}/api/v1/pipeline/steps/{secret}/status?x={secret}"
                ) as done:
                    done(503)
                with command_span(["git", "diff", secret]) as done:
                    done(0)
                with (
                    pytest.raises(subprocess.CalledProcessError),
                    command_span(["/usr/bin/lxc", secret]),
                ):
                    raise subprocess.CalledProcessError(17, secret, stderr=secret)
                with command_span([secret, secret]):
                    pass

            pool.submit(carry_worker_io(work)).result()
            return int(step.trace_id, 16)

    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(invoke) for _ in range(2)]
        ids = {f.result() for f in futures}
    with http_span("POST", secret), command_span(["git"]):
        pass
    all_spans = exporter.get_finished_spans()
    assert len(ids) == 2 and len(all_spans) == 8
    for trace_id in ids:
        spans = {span.name: span for span in all_spans if span.context.trace_id == trace_id}
        step = spans.pop("activity.step")
        assert all(s.parent.span_id == step.context.span_id for s in spans.values())
        http = spans["http.request"]
        assert http.attributes == {
            "vmp.schema_version": "1",
            "http.request.method": "GET",
            "url.path": "/api/v1/pipeline/steps/{step_uid}/status",
            "http.response.status_code": 503,
        }
        assert http.status.status_code == StatusCode.ERROR
        assert spans["exec git"].attributes == {
            "vmp.schema_version": "1",
            "process.executable.name": "git",
            "vmp.command_verb": "diff",
            "process.exit.code": 0,
        }
        assert spans["exec lxc"].attributes == {
            "vmp.schema_version": "1",
            "process.executable.name": "lxc",
            "process.exit.code": 17,
        }
        assert spans["exec lxc"].status.status_code == StatusCode.ERROR
    assert all(secret not in span.to_json() for span in all_spans)
    assert tracing.shutdown()


def test_concurrent_s3_transfer_threads_keep_their_client_owner(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Barrier, Thread

    boto3 = pytest.importorskip("boto3")
    barrier = Barrier(2, timeout=10)

    class Server(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_HEAD(self):
            barrier.wait()
            self.send_response(200)
            self.send_header("Content-Length", "1")
            self.end_headers()

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "1")
            self.end_headers()
            self.wfile.write(b"x")

    exporter = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(provider, Scrubber([]), allowed_names=frozenset({"activity.step"}))
    with ThreadingHTTPServer(("127.0.0.1", 0), Server) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def download(index):
            with tracing.span("activity.step", {}, new_trace=True):
                client = boto3.client(
                    "s3",
                    endpoint_url=f"http://127.0.0.1:{server.server_port}",
                    aws_access_key_id="fixture",
                    aws_secret_access_key="fixture",
                    region_name="us-east-1",
                )
                try:
                    trace_s3_client(client, owned_transfers=True)
                    client.download_file(
                        "private-bucket", "private-object", str(tmp_path / str(index))
                    )
                finally:
                    client.close()

        try:
            with ThreadPoolExecutor(2) as pool:
                list(pool.map(download, range(2)))
        finally:
            server.shutdown()
            thread.join()
            tracing.shutdown()

    spans = exporter.get_finished_spans()
    steps = [s for s in spans if s.name == "activity.step"]
    assert len(steps) == 2 and len(spans) == 6
    for step in steps:
        calls = [s for s in spans if s.parent and s.parent.span_id == step.context.span_id]
        assert [s.attributes["http.request.method"] for s in calls] == ["HEAD", "GET"]
        assert all(s.context.trace_id == step.context.trace_id for s in calls)
    assert all("private-" not in s.to_json() for s in spans)


def test_git_verbs_are_read_past_global_options_and_vmp_step_routes_are_named():
    from seceng_common.worker_io import _http_path, _verb

    assert _verb("git", ["git", "-C", "/private/dir", "apply"]) == "apply"
    assert _verb("git", ["git", "-c", "user.name=x", "-C", "/d", "commit"]) == "commit"
    assert _verb("git", ["git", "-C"]) == "-C"
    assert _verb("lxc", ["lxc", "exec"]) == "exec"
    step = "/api/v1/pipeline/steps/2b931adf-363a-485c-a1d9-594ca016f00e/"
    assert (
        _http_path(f"https://vmp{step}transcript") == "/api/v1/pipeline/steps/{step_uid}/transcript"
    )
    assert _http_path(f"https://vmp{step}token") == "/api/v1/pipeline/steps/{step_uid}/token"
    assert _http_path(f"https://vmp{step}transcripts/index") is None


def test_the_one_remaining_private_httpx_hook_still_exists_in_the_pinned_version():
    # trace_httpx_client wraps this per-attempt send; a version without it fails here first.
    import inspect

    import httpx

    parameters = list(inspect.signature(httpx.Client._send_single_request).parameters)
    assert parameters == ["self", "request"]


@pytest.fixture
def default_rosters(monkeypatch):
    """Restore the module's rosters after a test configures its own."""
    from seceng_common import worker_io

    monkeypatch.setattr(worker_io, "_VERBS", worker_io._VERBS)
    monkeypatch.setattr(worker_io, "_STEP_PATH", worker_io._STEP_PATH)
    return worker_io


def test_a_consumer_names_its_own_commands_and_step_routes(default_rosters):
    worker_io = default_rosters
    assert worker_io._http_path("/api/v1/pipeline/steps/abc/transcript").endswith("/transcript")
    assert worker_io._http_path("/api/v1/pipeline/steps/abc/verdict") is None
    worker_io.configure_worker_io(
        verbs={**worker_io.DEFAULT_VERBS, "dpkg-source": {"-x", "--before-build"}},
        step_routes=[*worker_io.DEFAULT_STEP_ROUTES, "verdict", "review/notes"],
    )
    assert worker_io._http_path("/api/v1/pipeline/steps/abc/verdict") == (
        "/api/v1/pipeline/steps/{step_uid}/verdict"
    )
    assert worker_io._http_path("/api/v1/pipeline/steps/abc/review/notes").endswith("/review/notes")
    assert "dpkg-source" in worker_io._VERBS and "git" in worker_io._VERBS
    worker_io.configure_worker_io(verbs={"git": {"apply"}})
    assert set(worker_io._VERBS) == {"git"}


@pytest.mark.parametrize(
    "options",
    [
        {"verbs": {"git": "apply"}},
        {"verbs": {"Git Tool": {"apply"}}},
        {"verbs": {"git": {"apply --private-arg value"}}},
        {"step_routes": []},
        {"step_routes": "transcript"},
        {"step_routes": ["../escape"]},
        {"step_routes": ["{step_uid}"]},
    ],
)
def test_rosters_are_bounded_tokens_never_free_text(default_rosters, options):
    worker_io = default_rosters
    before = (worker_io._VERBS, worker_io._STEP_PATH)
    with pytest.raises(ValueError):
        worker_io.configure_worker_io(**options)
    assert before == (worker_io._VERBS, worker_io._STEP_PATH)


def test_todays_rosters_are_the_defaults():
    from seceng_common import worker_io

    assert worker_io._VERBS is worker_io.DEFAULT_VERBS
    assert "-C" not in worker_io.DEFAULT_VERBS["git"]
    assert (
        worker_io._step_path(worker_io.DEFAULT_STEP_ROUTES).pattern == worker_io._STEP_PATH.pattern
    )
