"""A body arrives by its deadline, and one listener holds at most its share of the host's bytes."""

import json
import os
import select
import socket
import subprocess
import sys
import textwrap
import time
from contextlib import ExitStack, suppress

import httpx

from seceng_common.relay import http
from seceng_common.relay.http import (
    DEFAULT_MEMORY_MAX_BYTES,
    HostBudget,
    host_request_bytes,
    model_relay,
)

_HEAD = b"POST /api/v1/chat/completions HTTP/1.1\r\nHost: relay\r\nContent-Length: %d\r\n\r\n"


def _upstream(seen):
    def answer(request):
        seen.append(request.read())
        return httpx.Response(200, content=iter([b'{"choices":[]}']))

    return httpx.MockTransport(answer)


def _connect(path):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(10)
    client.connect(str(path))
    return client


def _trickle(client, gap, give_up):
    """Send a byte every ``gap`` seconds until the relay answers; return the answer and the wait."""
    answer, started = b"", time.monotonic()
    while b"\r\n\r\n" not in answer and time.monotonic() - started < give_up:
        with suppress(OSError):
            client.sendall(b"x")
        if select.select([client], [], [], gap)[0]:
            if not (chunk := _read(client)):
                break
            answer += chunk
    return answer, time.monotonic() - started


def _read(client):
    """Read what the relay sent; a close with our bytes unread reads as reset, which is a close."""
    try:
        return client.recv(4096)
    except ConnectionResetError:
        return b""


def _wait_for(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


def test_a_trickled_body_is_cut_at_its_deadline_and_its_bytes_released_at_once(monkeypatch):
    monkeypatch.setattr(http, "_BODY_DEADLINE_SECONDS", 1.0)
    budget = HostBudget(max_connections=8, max_body_bytes=64 << 20)
    seen = []
    with model_relay(api_key="k", transport=_upstream(seen), budget=budget) as path:
        client = _connect(path)
        client.sendall(_HEAD % 1000)
        # Each byte arrives well inside the per-read timeout; only the deadline ends it.
        answer, waited = _trickle(client, 0.2, give_up=10)
        assert answer.startswith(b"HTTP/1.1 408 Request Timeout\r\n")
        assert 1.0 <= waited < 5
        # Released before the 408 was written: the whole budget is free again.
        assert budget.acquire_bytes(64 << 20)
        budget.release_bytes(64 << 20)
        assert _wait_for(lambda: _read(client) == b"")
        client.close()
    assert seen == []
    assert budget.counts()["body_timeouts"] == 1


def test_the_per_read_timeout_still_cuts_a_stalled_body_inside_its_deadline(monkeypatch):
    monkeypatch.setattr(http, "_BOX_IO_TIMEOUT_SECONDS", 0.5)
    budget = HostBudget(max_connections=8, max_body_bytes=64 << 20)
    with model_relay(api_key="k", transport=_upstream([]), budget=budget) as path:
        client = _connect(path)
        client.sendall(_HEAD % 1000 + b"x")
        answer, waited = _trickle(client, 1.0, give_up=10)
        assert answer.startswith(b"HTTP/1.1 408 ") and waited < 5
        client.close()
    assert budget.counts()["body_timeouts"] == 1


def test_one_listener_at_its_share_gets_a_503_while_another_listener_is_served():
    budget = HostBudget(max_connections=64, max_body_bytes=256 << 20)
    assert budget.listener_bytes == 64 << 20
    seen = []
    with ExitStack() as stack:
        greedy, other = (
            stack.enter_context(model_relay(api_key="k", transport=_upstream(seen), budget=budget))
            for _ in range(2)
        )
        # Four bodies at the relay's 16 MiB cap, begun and never finished, hold the share.
        held = [stack.enter_context(_connect(greedy)) for _ in range(4)]
        for client in held:
            client.sendall(_HEAD % (16 << 20) + b"{")
        assert _wait_for(lambda: budget._bytes == 192 << 20)
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(greedy))) as client:
            refused = client.post("http://relay/api/v1/chat/completions", content=b"{}")
        assert refused.status_code == 503
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(other))) as client:
            served = client.post("http://relay/api/v1/chat/completions", content=b"{}")
        assert served.status_code == 200 and seen == [b"{}"]
        for client in held:
            client.close()
        assert _wait_for(lambda: budget._bytes == 256 << 20)
    assert budget.counts()["listener_refusals"] == 1


def test_a_body_at_the_relays_cap_sent_at_once_is_forwarded_whole():
    budget = HostBudget(
        max_connections=256, max_body_bytes=host_request_bytes(DEFAULT_MEMORY_MAX_BYTES)
    )
    body = b"x" * (16 << 20)
    seen = []
    with (
        model_relay(api_key="k", transport=_upstream(seen), budget=budget) as path,
        httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client,
    ):
        response = client.post("http://relay/api/v1/chat/completions", content=body)
    assert response.status_code == 200 and seen == [body]
    assert budget.counts() == {
        "parse_fallbacks": 0,
        "body_timeouts": 0,
        "listener_refusals": 0,
        "stream_fallbacks": 0,
    }


def test_eight_recorded_16_mib_streams_stay_within_a_listeners_share_and_keep_their_cost():
    # One box at its limits: eight recorded calls at once, each streaming the
    # relay's 16 MiB response cap in events of one token. Kept whole, each
    # stream's parsed events take 80-130 MiB, and the old relay passed 1 GiB.
    # Charged to the box's share as they arrive, every stream stops its
    # content record at the share and reads the rest for its usage alone.
    script = textwrap.dedent(
        """
        import json, resource, tempfile, threading, uuid
        from pathlib import Path
        import httpx
        from seceng_common.relay.async_spool import AsyncRelaySpool
        from seceng_common.relay.capture import RelayCapture
        from seceng_common.relay.http import (
            DEFAULT_MEMORY_MAX_BYTES, HostBudget, host_request_bytes, model_relay,
        )
        from seceng_common.relay.merge import read_spools
        from seceng_common.relay.spool import RelaySpool
        from seceng_common.scrubber import Scrubber

        cap, piece_cap = 16 << 20, 1 << 20
        event = (b'data: {"id":"gen-1","object":"chat.completion.chunk","created":1,"model":"m",'
                 b'"choices":[{"index":0,"delta":{"content":"tok "},"finish_reason":null}]}\\n\\n')
        tail = (b'data: {"id":"gen-1","choices":[],"usage":{"prompt_tokens":3,'
                b'"completion_tokens":9,"cost":0.0123}}\\n\\ndata: [DONE]\\n\\n')
        piece = event * (piece_cap // len(event))
        pieces = cap // len(piece) - 1
        room = min(piece_cap, cap - pieces * len(piece)) - len(tail)
        last = event * (room // len(event)) + tail
        budget = HostBudget(
            max_connections=256,
            max_body_bytes=host_request_bytes(DEFAULT_MEMORY_MAX_BYTES),
            parse_wait=600,
        )
        root = Path(tempfile.mkdtemp())
        step = str(uuid.uuid4())
        (root / step).mkdir(mode=0o700)
        spool = RelaySpool(root / step / "box.jsonl", Scrubber(["k"]), max_record_bytes=32 << 20)
        # The relay unit's own limits.
        session = RelayCapture(
            AsyncRelaySpool(spool, max_record_bytes=32 << 20, record_slot=budget.record_slot),
            role="r", conversation="c", key_name="k", attempt=1, max_active=8, queue_size=16,
            max_chunk_bytes=piece_cap, max_request_bytes=cap, max_response_bytes=cap,
            max_event_bytes=cap, budget=budget,
        )

        def stream():
            for _ in range(pieces):
                yield piece
            yield last

        def upstream(request):
            request.read()
            return httpx.Response(
                200, headers={"content-type": "text/event-stream"}, content=stream()
            )

        served = []
        with model_relay(
            api_key="k", transport=httpx.MockTransport(upstream), observer_factory=session,
            observer_drain_timeout=600, budget=budget,
        ) as path:
            def call():
                transport = httpx.HTTPTransport(uds=str(path))
                with httpx.Client(transport=transport, timeout=600) as client:
                    with client.stream(
                        "POST", "http://localhost/api/v1/chat/completions",
                        json={"model": "m", "stream": True, "messages": []},
                    ) as response:
                        for _ in response.iter_raw():
                            pass
                        served.append(response.status_code)

            threads = [threading.Thread(target=call) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        result = session.close(600)
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
        with read_spools(
            root, step, ["box.jsonl"], max_total_bytes=1 << 30, max_record_bytes=32 << 20
        ) as records:
            costs = sorted(str(record.payload["cost_usd"]) for record in records)
        whole = budget.acquire_bytes(budget.max_body_bytes)
        print(json.dumps({
            "served": served.count(200), "drained": result.drained, "dropped": result.dropped,
            "costs": costs, "fallbacks": budget.counts().get("stream_fallbacks"),
            "released": whole, "peak_mib": peak,
        }))
        """
    )
    env = {**os.environ, "MALLOC_ARENA_MAX": "2"}
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=900,
        check=True,
        env=env,
    )
    outcome = json.loads(result.stdout)
    assert outcome.pop("peak_mib") < 256
    assert outcome == {
        "served": 8,
        "drained": True,
        "dropped": 0,
        "costs": ["0.0123"] * 8,
        "fallbacks": 8,
        "released": True,
    }
