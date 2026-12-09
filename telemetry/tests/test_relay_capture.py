"""A review relay recording session drains bounded, attributed exchanges."""

import socket
import threading
import time
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from functools import partial

import httpx
import pytest

from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.capture import RelayCapture
from seceng_common.relay.http import model_relay
from seceng_common.relay.merge import read_spools
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber


def _session(tmp_path, *, max_active=4):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step_uid = str(uuid.uuid4())
    step = root / step_uid
    step.mkdir(mode=0o700)
    spool = RelaySpool(step / "review.jsonl", Scrubber(["private-key"]), max_record_bytes=8192)
    late = partial(
        RelaySpool, step / "review.late.jsonl", Scrubber(["private-key"]), max_record_bytes=8192
    )
    sink = AsyncRelaySpool(spool, max_record_bytes=8192, late_spool=late)
    session = RelayCapture(
        sink,
        role="reviewer",
        conversation="review",
        key_name="patching-dev",
        attempt=2,
        max_active=max_active,
        queue_size=8,
        max_chunk_bytes=8192,
        max_request_bytes=8192,
        max_response_bytes=8192,
        max_event_bytes=8192,
    )
    return root, step_uid, session


def test_real_relay_streams_and_drains_attributed_redacted_records(tmp_path):
    root, step_uid, session = _session(tmp_path)
    wire = (
        b'data: {"id":"gen-1","choices":[{"index":0,"delta":{"content":"ok"}}]}\n\n'
        b'data: {"choices":[],"usage":{"prompt_tokens":3,"cost":0.000000123456789}}\n\n'
        b"data: [DONE]\n\n"
    )

    body = (
        b'{"model":"m","messages":[{"role":"user","content":"private-key"}],'
        b'"temperature":0.1234567890123456789}'
    )
    seen = []

    def upstream(request):
        seen.append(request)
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, content=iter([wire])
        )

    with (
        model_relay(
            api_key="private-key",
            transport=httpx.MockTransport(upstream),
            observer_factory=session,
            observer_drain_timeout=3,
        ) as socket_path,
        httpx.Client(transport=httpx.HTTPTransport(uds=str(socket_path))) as client,
    ):
        response = client.post("http://localhost/api/v1/chat/completions", content=body)
        assert response.content == wire
    assert seen[0].headers["accept-encoding"] == "identity"
    # Forwarded byte for byte: the relay asks for nothing, and the cost still comes back.
    assert seen[0].read() == body
    result = session.close(3)
    assert result.drained and result.spool_usable and result.observed == 1 and result.dropped == 0
    with read_spools(
        root, step_uid, ["review.jsonl"], max_total_bytes=8192, max_record_bytes=8192
    ) as records:
        assert len(records) == 1
        payload = records[0].payload
        assert payload["generation_id"] == "gen-1"
        assert payload["cost_usd"] == Decimal("0.000000123456789")
        assert payload["key_name"] == "patching-dev" and payload["attempt"] == 2
        assert payload["client_disconnected"] is False
        assert "private-key" not in repr(payload)


@pytest.mark.parametrize("before_headers", [False, True])
def test_disconnected_client_does_not_lose_late_billed_response(tmp_path, before_headers):
    root, step_uid, session = _session(tmp_path)
    started, release = threading.Event(), threading.Event()

    def upstream(_request):
        def chunks():
            yield b'{"id":"late-generation",'
            if not before_headers:
                started.set()
                assert release.wait(5)
            yield b'"model":"m","choices":[],"usage":{"cost":0.000000123456789}}'

        if before_headers:
            started.set()
            assert release.wait(5)
        return httpx.Response(200, headers={"content-type": "application/json"}, content=chunks())

    with model_relay(
        api_key="private-key",
        transport=httpx.MockTransport(upstream),
        observer_factory=session,
        observer_drain_timeout=5,
    ) as socket_path:
        wire = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        wire.settimeout(5)
        try:
            wire.connect(str(socket_path))
            body = b'{"model":"m","messages":[]}'
            wire.sendall(
                b"POST /api/v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            assert started.wait(5)
            wire.shutdown(socket.SHUT_RDWR)
        finally:
            wire.close()
            release.set()
    result = session.close(5)
    assert result.drained and result.spool_usable and result.observed == 1 and result.dropped == 0
    with read_spools(
        root, step_uid, ["review.jsonl"], max_total_bytes=8192, max_record_bytes=8192
    ) as records:
        assert len(records) == 1
        assert records[0].payload["generation_id"] == "late-generation"
        assert records[0].payload["cost_usd"] == Decimal("0.000000123456789")
        # Billed and kept, but marked: the box never received it.
        assert records[0].payload["client_disconnected"] is True
        assert records[0].payload["error_class"] is None


def test_disconnect_without_observer_stops_reading_upstream(monkeypatch):
    from seceng_common.relay import http as relay_http

    started, release, handled = threading.Event(), threading.Event(), threading.Event()
    yielded = []
    original = relay_http._RelayServer.handle_error

    def handle_error(server, request, address):
        try:
            original(server, request, address)
        finally:
            handled.set()

    monkeypatch.setattr(relay_http._RelayServer, "handle_error", handle_error)

    def upstream(_request):
        def chunks():
            yield b"first"
            started.set()
            assert release.wait(5)
            yielded.append("second")
            yield b"second"
            yielded.append("third")
            yield b"third"

        return httpx.Response(200, content=chunks())

    with model_relay(api_key="private-key", transport=httpx.MockTransport(upstream)) as path:
        wire = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        wire.settimeout(5)
        try:
            wire.connect(str(path))
            wire.sendall(b"GET /api/v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert started.wait(5)
            wire.shutdown(socket.SHUT_RDWR)
        finally:
            wire.close()
            release.set()
        assert handled.wait(5)
    assert yielded == ["second"]


def test_close_waits_for_inflight_and_counts_refused_calls(tmp_path):
    root, step_uid, session = _session(tmp_path, max_active=1)
    response = httpx.Response(200, headers={"content-type": "application/json"})
    args = ("POST", "/api/v1/chat/completions", b'{"model":"m","messages":[]}', response)
    observer = session(*args, datetime.now(UTC), time.monotonic())
    assert observer is not None
    assert session(*args, datetime.now(UTC), time.monotonic()) is None
    # Cut with the call in flight: the spool is closed, empty, for its owner to claim.
    initial = session.close(0)
    assert not initial.drained and initial.spool_usable
    assert observer.feed(b'{"id":"gen","choices":[]}')
    observer.finish(status_code=200)
    result = session.close(3)
    assert result.drained and result.spool_usable and result.observed == 2 and result.dropped == 1
    with read_spools(
        root,
        step_uid,
        ["review.jsonl", "review.late.jsonl"],
        max_total_bytes=8192,
        max_record_bytes=8192,
    ) as records:
        assert [record.payload["generation_id"] for record in records] == ["gen"]


def _records(root, step_uid):
    with read_spools(
        root, step_uid, ["review.jsonl"], max_total_bytes=1 << 20, max_record_bytes=8192
    ) as records:
        return [record.payload for record in records]


def test_a_compressed_response_still_yields_a_short_record_of_the_call(tmp_path):
    root, step_uid, session = _session(tmp_path)
    response = httpx.Response(200, headers={"content-encoding": "gzip"})
    observer = session(
        "POST",
        "/api/v1/chat/completions",
        b'{"model":"m","messages":[]}',
        response,
        datetime.now(UTC),
        time.monotonic(),
    )
    assert observer is not None
    observer.feed(b"\x1f\x8b compressed bytes")
    observer.finish(status_code=200)
    result = session.close(3)
    assert result.drained and result.spool_usable and result.dropped == 0
    (payload,) = _records(root, step_uid)
    assert payload["content_recorded"] is False and payload["request_format"] == "chat"
    assert payload["messages"] == [] and payload["response"] is None
    assert payload["response_bytes"] == len(b"\x1f\x8b compressed bytes") and payload["usage"] == {}


def test_an_unreadable_model_request_still_yields_a_short_record(tmp_path):
    root, step_uid, session = _session(tmp_path)
    response = httpx.Response(200, headers={"content-type": "application/json"})
    observer = session(
        "POST",
        "/api/v1/chat/completions",
        b"not-json",
        response,
        datetime.now(UTC),
        time.monotonic(),
    )
    assert observer is not None
    assert observer.feed(b'{"id":"gen","choices":[],"usage":{"cost":0.5}}')
    observer.finish(status_code=200)
    result = session.close(3)
    assert result.drained and result.spool_usable and result.observed == 1 and result.dropped == 0
    (payload,) = _records(root, step_uid)
    assert payload["content_recorded"] is False and payload["generation_id"] == "gen"
    assert payload["cost_usd"] == Decimal("0.5") and "not-json" not in repr(payload)


def test_upstream_wait_is_counted_as_inflight_before_headers_arrive(tmp_path):
    _root, _step_uid, session = _session(tmp_path)
    entered, release = threading.Event(), threading.Event()
    results = []

    def upstream(_request):
        entered.set()
        assert release.wait(3)
        return httpx.Response(200, content=iter([b'{"id":"generation","choices":[]}']))

    with model_relay(
        api_key="private-key",
        transport=httpx.MockTransport(upstream),
        observer_factory=session,
        observer_drain_timeout=3,
    ) as socket_path:

        def call():
            with httpx.Client(transport=httpx.HTTPTransport(uds=str(socket_path))) as client:
                results.append(
                    client.post(
                        "http://localhost/api/v1/chat/completions",
                        content=b'{"model":"m","messages":[]}',
                    ).status_code
                )

        thread = threading.Thread(target=call)
        thread.start()
        assert entered.wait(3)
        assert not session.close(0).drained
        release.set()
        thread.join(3)
        assert not thread.is_alive() and results == [200]
    result = session.close(3)
    assert result.drained and result.spool_usable and result.observed == 1 and result.dropped == 0


def test_timed_out_relay_shutdown_finishes_capture_after_response(tmp_path):
    _root, _step_uid, session = _session(tmp_path)
    entered, release = threading.Event(), threading.Event()

    def upstream(_request):
        entered.set()
        assert release.wait(3)
        return httpx.Response(200, content=iter([b'{"id":"generation","choices":[]}']))

    with model_relay(
        api_key="private-key",
        transport=httpx.MockTransport(upstream),
        observer_factory=session,
        observer_drain_timeout=0,
    ) as socket_path:

        def call():
            try:
                with httpx.Client(transport=httpx.HTTPTransport(uds=str(socket_path))) as client:
                    client.post(
                        "http://localhost/api/v1/chat/completions",
                        content=b'{"model":"m","messages":[]}',
                    )
            except httpx.HTTPError:
                pass

        thread = threading.Thread(target=call)
        thread.start()
        assert entered.wait(3)
    assert not session.close(0).drained
    release.set()
    thread.join(3)
    assert not thread.is_alive()
    deadline = time.monotonic() + 5
    result = session.close(0.05)
    while (not result.drained or not result.spool_usable) and time.monotonic() < deadline:
        threading.Event().wait(0.01)
        result = session.close(0.05)
    assert result.drained and result.spool_usable and result.observed == 1


def test_disconnected_request_survives_listener_drain_timeout(tmp_path):
    root, step_uid, session = _session(tmp_path)
    entered, release = threading.Event(), threading.Event()

    def upstream(_request):
        entered.set()
        assert release.wait(5)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=iter(
                [b'{"id":"late-after-drain","model":"m","choices":[],"usage":{"cost":0.125}}']
            ),
        )

    try:
        with (
            model_relay(
                api_key="private-key",
                transport=httpx.MockTransport(upstream),
                observer_factory=session,
                observer_drain_timeout=0,
            ) as socket_path,
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wire,
        ):
            wire.settimeout(5)
            wire.connect(str(socket_path))
            body = b'{"model":"m","messages":[]}'
            wire.sendall(
                b"POST /api/v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            assert entered.wait(5)
            wire.shutdown(socket.SHUT_RDWR)
        assert not session.close(0).drained
    finally:
        release.set()
    deadline = time.monotonic() + 5
    result = session.close(0.05)
    while (not result.drained or not result.spool_usable) and time.monotonic() < deadline:
        threading.Event().wait(0.01)
        result = session.close(0.05)
    assert result.drained and result.spool_usable
    # The late response is kept, beside the spool the cut closed.
    with read_spools(
        root, step_uid, ["review.late.jsonl"], max_total_bytes=8192, max_record_bytes=8192
    ) as records:
        assert records[0].payload["generation_id"] == "late-after-drain"
        assert records[0].payload["cost_usd"] == Decimal("0.125")
