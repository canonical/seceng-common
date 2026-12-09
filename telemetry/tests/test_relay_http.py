"""The shared relay preserves streaming and keeps the provider key on the host."""

import json
import socket
import threading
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

    def upstream(request):
        requests.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream", "x-generation-id": "header-id"},
            content=iter([wire]),
        )

    def factory(_method, _target, body, _response, observed_at, started):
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
            response = client.post(
                "http://relay.invalid/api/v1/chat/completions",
                content=b'{"model":"m","messages":[{"role":"user","content":"host-secret"}]}',
            )
            assert response.content == wire
        assert done.wait(3)
    assert len(exchanges) == 1 and exchanges[0].close(3) and sink.close(3)
    assert json.loads(requests[0].content)["usage"]["include"] is True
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
        wire.sendall(request)
        if half_close:
            wire.shutdown(socket.SHUT_WR)
        answer = bytearray()
        try:
            while chunk := wire.recv(65536):
                answer.extend(chunk)
        except ConnectionResetError:
            # A shed connection is closed with the request unread, after its answer.
            if not answer:
                raise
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


@pytest.mark.parametrize(
    "target",
    [
        b"/api/v1/./chat/completions",
        b"/api/v1/x/../chat/completions",
        b"/api/v1/chat/completion%73",
        b"/api/v1//chat/completions",
        b"/api/v1/chat/completions/.",
    ],
)
def test_a_target_the_relay_would_normalise_is_refused_not_forwarded_unrecorded(target):
    seen, observed = [], []

    def factory(*args):
        observed.append(args)

    def upstream(request):
        seen.append(request)
        return httpx.Response(200, content=b"{}")

    with model_relay(
        api_key="host-secret", transport=httpx.MockTransport(upstream), observer_factory=factory
    ) as path:
        assert b" 400 " in _raw(path, _post(target))
    assert seen == [] and observed == []


def test_the_observer_is_given_the_canonical_path_it_was_chosen_for():
    observed = []

    def factory(method, target, *_rest):
        observed.append((method, target))

    with model_relay(
        api_key="host-secret",
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=b"{}")),
        observer_factory=factory,
    ) as path:
        assert b" 200 " in _raw(path, _post(b"/api/v1/responses?x=1"))
        assert b" 200 " in _raw(path, b"GET /api/v1/models HTTP/1.1\r\nConnection: close\r\n\r\n")
    assert observed == [("POST", "/api/v1/responses")]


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


def test_a_body_too_large_to_parse_is_forwarded_unchanged_and_counted_as_dropped(tmp_path):
    from seceng_common.relay.capture import RelayCapture
    from seceng_common.relay.http import MAX_PARSED_REQUEST_BYTES

    root = tmp_path / "step"
    root.mkdir(mode=0o700)
    spool = RelaySpool(root / "box.jsonl", Scrubber(["host-secret"]), max_record_bytes=8192)
    sink = AsyncRelaySpool(spool, max_record_bytes=8192)
    capture = RelayCapture(
        sink,
        role="reviewer",
        conversation="review",
        key_name="dev",
        attempt=1,
        max_active=4,
        queue_size=8,
        max_chunk_bytes=8192,
        max_request_bytes=32 * 1024 * 1024,
        max_response_bytes=8192,
        max_event_bytes=8192,
    )
    body = b'{"model":"m","messages":[' + b"{}," * (MAX_PARSED_REQUEST_BYTES // 3) + b"{}]}"
    assert len(body) > MAX_PARSED_REQUEST_BYTES
    seen = []

    def upstream(request):
        seen.append(request.read())
        return httpx.Response(200, content=b"{}")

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
    assert result.observed == 1 and result.dropped == 1


def test_one_host_budget_bounds_every_listener_together():
    from seceng_common.relay.http import HostBudget

    entered, release = threading.Event(), threading.Event()

    def upstream(request):
        if request.url.path == "/api/v1/slow":
            entered.set()
            assert release.wait(5)
        return httpx.Response(200, content=b"{}")

    budget = HostBudget(max_connections=4, max_body_bytes=100)
    transport = httpx.MockTransport(upstream)
    with (
        model_relay(api_key="k", transport=transport, budget=budget) as first,
        model_relay(api_key="k", transport=transport, budget=budget) as second,
    ):
        held = threading.Thread(target=_raw, args=(first, _post(b"/api/v1/slow", b"x" * 80)))
        held.start()
        try:
            assert entered.wait(5)
            # The other listener has its own connection slots, but not its own bytes.
            assert b" 503 " in _raw(second, _post(b"/api/v1/models", b"y" * 50))
            assert b" 200 " in _raw(second, _post(b"/api/v1/models", b"y" * 20))
        finally:
            release.set()
            held.join(5)
        assert b" 200 " in _raw(second, _post(b"/api/v1/models", b"y" * 50))
    connections = HostBudget(max_connections=1, max_body_bytes=1000)
    entered.clear()
    release.clear()
    with (
        model_relay(api_key="k", transport=transport, budget=connections) as first,
        model_relay(api_key="k", transport=transport, budget=connections) as second,
    ):
        held = threading.Thread(target=_raw, args=(first, _post(b"/api/v1/slow")))
        held.start()
        try:
            assert entered.wait(5)
            assert b" 503 " in _raw(second, _post(b"/api/v1/models"))
        finally:
            release.set()
            held.join(5)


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
