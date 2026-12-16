"""The shared relay preserves streaming and keeps the provider key on the host."""

import json
import socket
import threading
import time
import uuid
from contextlib import ExitStack
from decimal import Decimal

import httpx
import pytest

from seceng_common.relay.async_exchange import AsyncRelayExchange
from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.http import model_relay
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber


def test_real_unix_socket_pins_origin_and_replaces_sandbox_credential():
    seen = []

    def upstream(request):
        seen.append(request)
        return httpx.Response(200, content=iter([b'{"choices":[]}']))

    with model_relay(api_key="host-secret", transport=httpx.MockTransport(upstream)) as path:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
            response = client.post(
                "http://relay.invalid/api/v1/chat/completions?stream=true",
                headers={
                    "Authorization": "Bearer sandbox-key",
                    "Connection": "keep-alive, X-Hop",
                    "X-Hop": "no",
                },
                content=b'{"model":"m","messages":[]}',
            )
        assert response.status_code == 200 and response.json() == {"choices": []}
    assert not path.exists()
    (request,) = seen
    assert str(request.url) == "https://openrouter.ai/api/v1/chat/completions?stream=true"
    assert request.headers["authorization"] == "Bearer host-secret"
    assert "x-hop" not in request.headers
    assert json.loads(request.content) == {"model": "m", "messages": []}


@pytest.mark.parametrize("target", [b"@evil.example/", b"https://evil.example/api/v1"])
def test_absolute_or_authority_target_cannot_redirect_provider_key(target):
    seen = []

    def upstream(request):
        seen.append(request)
        return httpx.Response(200)

    with (
        model_relay(api_key="host-secret", transport=httpx.MockTransport(upstream)) as path,
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wire,
    ):
        wire.settimeout(5)
        wire.connect(str(path))
        wire.sendall(b"GET " + target + b" HTTP/1.1\r\n\r\n")
        assert b" 400 " in wire.recv(1024)
    assert seen == []


def test_stream_is_forwarded_while_observer_records_scrubbed_exact_cost(tmp_path):
    spool = RelaySpool(tmp_path / "sandbox.jsonl", Scrubber(["host-secret"]), max_record_bytes=8192)
    sink = AsyncRelaySpool(spool, max_record_bytes=8192)
    done = threading.Event()
    exchanges = []
    requests = []
    wire = (
        b'data: {"id":"body-id","choices":[{"index":0,"delta":{"content":"hello"}}]}\n\n'
        b'data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,'
        b'"cost":0.000000000123456789}}\n\n'
        b"data: [DONE]\n\n"
    )
    sent = b'{"model":"m","messages":[{"role":"user","content":"host-secret"}]}'

    def upstream(request):
        requests.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream", "x-generation-id": "header-id"},
            content=iter([wire]),
        )

    def factory(_method, _target, body, _response, observed_at, started, _api):
        class Observer:
            exchange = None

            def on_response(self, response):
                self.exchange = AsyncRelayExchange(
                    body,
                    queue_size=8,
                    max_chunk_bytes=8192,
                    started_at=observed_at,
                    started_monotonic=started,
                    exchange_options={
                        "api": "chat",
                        "role": "reviewer",
                        "conversation": "review",
                        "sink": sink,
                        "max_request_bytes": 8192,
                        "max_response_bytes": 8192,
                        "max_event_bytes": 8192,
                        "streaming": True,
                        "generation_id": response.headers.get("x-generation-id"),
                    },
                )
                exchanges.append(self.exchange)

            def feed(self, chunk):
                return self.exchange.feed(chunk)

            def finish(self, *, status_code, error_class=None):
                self.exchange.finish(status_code=status_code, error_class=error_class)
                done.set()

        return Observer()

    with model_relay(
        api_key="host-secret", transport=httpx.MockTransport(upstream), observer_factory=factory
    ) as path:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
            response = client.post("http://relay.invalid/api/v1/chat/completions", content=sent)
            assert response.content == wire
        assert done.wait(3)
    assert len(exchanges) == 1 and exchanges[0].close(3) and sink.close(3)
    # Forwarded as sent: the provider reports the cost without being asked.
    assert requests[0].content == sent
    raw = (tmp_path / "sandbox.jsonl").read_text()
    record = json.loads(raw, parse_float=Decimal)
    assert record["payload"]["generation_id"] == "header-id"
    assert record["payload"]["cost_usd"] == Decimal("0.000000000123456789")
    assert "host-secret" not in raw


def _raw(path, request, *, half_close=False):
    """Send raw bytes to a listener; return what it answers before closing."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wire:
        wire.settimeout(5)
        wire.connect(str(path))
        unsent: OSError | None = None
        try:
            wire.sendall(request)
            if half_close:
                wire.shutdown(socket.SHUT_WR)
        except (BrokenPipeError, ConnectionResetError) as exc:
            # A connection over the cap is answered and closed unread, maybe before
            # the request is sent; the answer is still there to read, as httpx reads it.
            unsent = exc
        answer = bytearray()
        try:
            while chunk := wire.recv(65536):
                answer.extend(chunk)
        except ConnectionResetError:
            # A shed connection is closed with the request unread, after its answer.
            if not answer:
                raise
        if unsent is not None and not answer:
            raise unsent
        return bytes(answer)


def _post(target, body=b'{"model":"m","messages":[]}', headers=b""):
    return (
        b"POST "
        + target
        + b" HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n"
        + headers
        + b"Content-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
    )


def _capture(tmp_path, *, max_request_bytes=8192):
    from seceng_common.relay.capture import RelayCapture

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step_uid = str(uuid.uuid4())
    (root / step_uid).mkdir(mode=0o700)
    spool = RelaySpool(
        root / step_uid / "box.jsonl", Scrubber(["host-secret"]), max_record_bytes=1 << 20
    )
    sink = AsyncRelaySpool(spool, max_record_bytes=1 << 20)
    capture = RelayCapture(
        sink,
        role="reviewer",
        conversation="review",
        key_name="dev",
        attempt=1,
        max_active=4,
        queue_size=8,
        max_chunk_bytes=1 << 20,
        max_request_bytes=max_request_bytes,
        max_response_bytes=1 << 20,
        max_event_bytes=1 << 20,
    )
    return root, step_uid, capture


def _recorded(root, step_uid):
    from seceng_common.relay.merge import read_spools

    with read_spools(
        root, step_uid, ["box.jsonl"], max_total_bytes=1 << 22, max_record_bytes=1 << 20
    ) as records:
        return [record.payload for record in records]


_CHAT = b'{"model":"m","messages":[{"role":"user","content":"private prompt"}]}'
_CHAT_ANSWER = b'{"id":"gen-1","model":"m","choices":[],"usage":{"cost":0.25,"prompt_tokens":3}}'


@pytest.mark.parametrize(
    "target",
    [
        # mpurg's three probes, then the spellings a provider may also serve.
        b"/api/v1/./chat/completions",
        b"/api/v1/x/../chat/completions",
        b"/api/v1/chat/completion%73",
        b"/api/v1//chat/completions",
        b"/api/v1/chat/completions/",
        b"/API/v1/Chat/Completions",
        b"/api/v1/chat;v=1/completions;x",
    ],
)
def test_a_disguised_chat_call_is_forwarded_and_recorded_as_a_chat_call(tmp_path, target):
    root, step_uid, capture = _capture(tmp_path)
    seen = []

    def upstream(request):
        seen.append(request)
        return httpx.Response(
            200, headers={"content-type": "application/json"}, content=iter([_CHAT_ANSWER])
        )

    with model_relay(
        api_key="host-secret",
        transport=httpx.MockTransport(upstream),
        observer_factory=capture,
        observer_drain_timeout=3,
    ) as path:
        assert b" 200 " in _raw(path, _post(target, _CHAT))
    (request,) = seen
    assert request.headers["authorization"] == "Bearer host-secret"
    result = capture.close(3)
    records = _recorded(root, step_uid)
    assert result.observed == len(records) == 1 and result.dropped == 0
    (payload,) = records
    assert payload["request_format"] == "chat" and "content_recorded" not in payload
    assert payload["messages"] == [{"role": "user", "content": "private prompt"}]
    assert payload["cost_usd"] == Decimal("0.25") and payload["generation_id"] == "gen-1"


def test_every_forwarded_request_reaches_the_observer_with_its_kind():
    observed = []

    def factory(method, path, *_rest):
        observed.append((method, path, _rest[-1]))

    with model_relay(
        api_key="host-secret",
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=b"{}")),
        observer_factory=factory,
    ) as path:
        assert b" 200 " in _raw(path, _post(b"/api/v1/responses?x=1"))
        assert b" 200 " in _raw(path, b"GET /api/v1/models HTTP/1.1\r\nConnection: close\r\n\r\n")
        assert b" 200 " in _raw(path, _post(b"/api/v1/completions"))
        assert b" 200 " in _raw(
            path, b"GET /api/v1/chat/completions HTTP/1.1\r\nConnection: close\r\n\r\n"
        )
    assert observed == [
        ("POST", "/api/v1/responses", "responses"),
        ("GET", "/api/v1/models", "other"),
        ("POST", "/api/v1/completions", "other"),
        ("GET", "/api/v1/chat/completions", "other"),
    ]


@pytest.mark.parametrize(
    ("request_bytes", "answer", "headers", "cost"),
    [
        (
            _post(
                b"/api/v1/completions?api_key=private", b'{"model":"m","prompt":"private prompt"}'
            ),
            b'{"id":"gen-2","model":"m","choices":[{"text":"private answer"}],'
            b'"usage":{"prompt_tokens":5,"completion_tokens":2,"cost":0.5}}',
            {"content-type": "application/json"},
            Decimal("0.5"),
        ),
        (
            _post(b"/api/v1/completions", b'{"model":"m","prompt":"private prompt","stream":true}'),
            b'data: {"id":"gen-3","choices":[{"text":"private answer"}]}\n\n'
            b'data: {"id":"gen-3","model":"m","choices":[],"usage":{"prompt_tokens":5,"cost":0.75}}'
            b"\n\ndata: [DONE]\n\n",
            {"content-type": "text/event-stream"},
            Decimal("0.75"),
        ),
        (
            b"GET /api/v1/models?filter=private HTTP/1.1\r\nConnection: close\r\n\r\n",
            b'{"data":[{"id":"private-model","description":"private answer"}]}',
            {"content-type": "application/json"},
            None,
        ),
    ],
    ids=["json-completion", "sse-completion", "models"],
)
def test_any_other_endpoint_gets_a_counted_short_record_with_its_cost_and_no_content(
    tmp_path, request_bytes, answer, headers, cost
):
    root, step_uid, capture = _capture(tmp_path)
    transport = httpx.MockTransport(
        lambda _: httpx.Response(200, headers=headers, content=iter([answer]))
    )
    with model_relay(
        api_key="host-secret",
        transport=transport,
        observer_factory=capture,
        observer_drain_timeout=3,
    ) as path:
        assert b" 200 " in _raw(path, request_bytes)
    result = capture.close(3)
    records = _recorded(root, step_uid)
    assert result.observed == len(records) == 1 and result.dropped == 0
    (payload,) = records
    method = request_bytes.split(b" ", 1)[0].decode()
    assert payload["request_format"] == "other" and payload["content_recorded"] is False
    assert payload["method"] == method and payload["status_code"] == 200
    assert payload["path"] in {"/api/v1/completions", "/api/v1/models"}
    assert payload["response_bytes"] == len(answer)
    assert payload["request_bytes"] == len(request_bytes.split(b"\r\n\r\n", 1)[1])
    assert payload["messages"] == [] and payload["response"] is None
    assert payload["cost_usd"] == cost
    # No request or response content, and no query values, ever reach the record.
    assert "private" not in json.dumps(payload, default=str)


@pytest.mark.parametrize(
    ("request_bytes", "status"),
    [
        # Content-Length promises more than the box sends before hanging up.
        (b"POST /api/v1/chat/completions HTTP/1.1\r\nContent-Length: 1000\r\n\r\n0123456789", 400),
        (b"POST /api/v1/chat/completions HTTP/1.1\r\nContent-Length: +1_0\r\n\r\n0123456789", 400),
        (
            b"POST /api/v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\n"
            b"Content-Length: 10\r\n\r\n0123456789",
            400,
        ),
        (
            b"POST /api/v1/chat/completions HTTP/1.1\r\nTransfer-Encoding: identity\r\n"
            b"Transfer-Encoding: chunked\r\nContent-Length: 10\r\n\r\n0123456789",
            411,
        ),
    ],
)
def test_ambiguous_or_truncated_framing_is_refused(request_bytes, status):
    seen = []

    def upstream(request):
        seen.append(request.read())
        return httpx.Response(200)

    with model_relay(api_key="host-secret", transport=httpx.MockTransport(upstream)) as path:
        answer = _raw(path, request_bytes, half_close=True)
    assert answer.startswith(b"HTTP/1.0 %d " % status) or b" %d " % status in answer[:20]
    assert seen == []


def test_every_connection_header_names_hop_by_hop_headers():
    seen = []

    def upstream(request):
        seen.append(request)
        return httpx.Response(200, content=b"{}")

    with model_relay(api_key="host-secret", transport=httpx.MockTransport(upstream)) as path:
        _raw(
            path,
            _post(
                b"/api/v1/models",
                headers=b"Connection: X-First\r\nConnection: X-Secret\r\n"
                b"X-First: a\r\nX-Secret: b\r\n",
            ),
        )
    (request,) = seen
    assert "x-first" not in request.headers and "x-secret" not in request.headers


def test_a_body_too_large_to_parse_is_forwarded_unchanged_and_recorded_briefly(tmp_path):
    from seceng_common.relay.http import MAX_PARSED_REQUEST_BYTES

    root, step_uid, capture = _capture(tmp_path, max_request_bytes=32 * 1024 * 1024)
    body = b'{"model":"m","messages":[' + b"{}," * (MAX_PARSED_REQUEST_BYTES // 3) + b"{}]}"
    assert len(body) > MAX_PARSED_REQUEST_BYTES
    seen = []

    def upstream(request):
        seen.append(request.read())
        return httpx.Response(
            200, headers={"content-type": "application/json"}, content=iter([_CHAT_ANSWER])
        )

    with model_relay(
        api_key="host-secret",
        transport=httpx.MockTransport(upstream),
        observer_factory=capture,
        observer_drain_timeout=3,
    ) as path:
        assert b" 200 " in _raw(path, _post(b"/api/v1/chat/completions", body))
    # Not parsed to ask for billed usage, and not parsed by the recorder.
    assert seen == [body]
    result = capture.close(3)
    (payload,) = _recorded(root, step_uid)
    assert result.observed == 1 and result.dropped == 0
    assert payload["request_format"] == "chat" and payload["content_recorded"] is False
    assert payload["request_bytes"] == len(body) and payload["cost_usd"] == Decimal("0.25")


def test_one_host_budget_bounds_every_listener_together():
    from seceng_common.relay.http import HostBudget

    entered, release = threading.Semaphore(0), threading.Event()

    def upstream(request):
        if request.url.path == "/api/v1/slow":
            entered.release()
            assert release.wait(5)
        return httpx.Response(200, content=b"{}")

    # Each listener may hold a quarter of the 400 bytes; four together hold 320.
    budget = HostBudget(max_connections=8, max_body_bytes=400)
    transport = httpx.MockTransport(upstream)
    with ExitStack() as stack:
        *holders, last = (
            stack.enter_context(model_relay(api_key="k", transport=transport, budget=budget))
            for _ in range(5)
        )
        held = [
            threading.Thread(target=_raw, args=(path, _post(b"/api/v1/slow", b"x" * 80)))
            for path in holders
        ]
        for thread in held:
            thread.start()
        try:
            for _ in held:
                assert entered.acquire(timeout=5)
            # The last listener has its own connection slots and share, but not its own bytes.
            assert b" 503 " in _raw(last, _post(b"/api/v1/models", b"y" * 90))
            assert b" 200 " in _raw(last, _post(b"/api/v1/models", b"y" * 20))
        finally:
            release.set()
            for thread in held:
                thread.join(5)
        assert b" 200 " in _raw(last, _post(b"/api/v1/models", b"y" * 90))
    assert budget.counts()["listener_refusals"] == 0
    connections = HostBudget(max_connections=1, max_body_bytes=1000)
    entered = threading.Semaphore(0)
    release.clear()
    with (
        model_relay(api_key="k", transport=transport, budget=connections) as first,
        model_relay(api_key="k", transport=transport, budget=connections) as second,
    ):
        held = threading.Thread(target=_raw, args=(first, _post(b"/api/v1/slow")))
        held.start()
        try:
            assert entered.acquire(timeout=5)
            assert b" 503 " in _raw(second, _post(b"/api/v1/models"))
        finally:
            release.set()
            held.join(5)


def test_a_burst_of_connections_waits_for_a_busy_listener(monkeypatch):
    from seceng_common.relay import http as relay_http

    process_request = relay_http._RelayServer.process_request

    def busy(self, request, client_address):
        # A loaded host: the accept loop falls behind the box's burst.
        time.sleep(0.05)
        process_request(self, request, client_address)

    monkeypatch.setattr(relay_http._RelayServer, "process_request", busy)
    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=b"{}"))
    burst = 12
    start = threading.Barrier(burst)
    answers, errors = [], []

    def call():
        start.wait()
        try:
            answers.append(_raw(path, _post(b"/api/v1/models")))
        except OSError as exc:
            errors.append(type(exc).__name__)

    with model_relay(api_key="k", transport=transport) as path:
        threads = [threading.Thread(target=call) for _ in range(burst)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
    assert errors == []
    assert len(answers) == burst and all(b" 200 " in answer for answer in answers)


def test_a_failing_span_factory_is_logged_and_never_alters_forwarding(caplog):
    def broken():
        raise RuntimeError("tracing down")

    with (
        caplog.at_level("WARNING", logger="seceng_common.relay.http"),
        model_relay(
            api_key="k",
            transport=httpx.MockTransport(lambda _: httpx.Response(200, content=b"{}")),
            span_factory=broken,
        ) as path,
    ):
        assert b" 200 " in _raw(path, _post(b"/api/v1/models"))
    assert "model relay: request span unavailable" in caplog.messages
