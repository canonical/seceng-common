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
    sink = AsyncRelaySpool(spool, queue_size=8, max_record_bytes=8192)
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
