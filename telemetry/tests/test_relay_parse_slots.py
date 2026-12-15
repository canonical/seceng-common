"""Whole-body parses share two slots across the host; no model call waits for one."""

import json
import os
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from decimal import Decimal
from pathlib import Path

import httpx

from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.capture import RelayCapture
from seceng_common.relay.http import SMALL_PARSE_BYTES, HostBudget, model_relay
from seceng_common.relay.merge import read_spools
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber

_BODY = b'{"model":"m","messages":[{"role":"user","content":"hi"}]}'
_REPLY = b'{"id":"gen","model":"m","choices":[],"usage":{"prompt_tokens":3,"cost":0.001}}'


def test_sixteen_concurrent_requests_at_the_parse_cap_stay_within_the_relays_memory(tmp_path):
    # The R3 probe end to end: 16 bodies at the 4 MiB parse cap, of objects the
    # smallest JSON allows, forwarded and recorded whole at once by two
    # listeners at the unit's eight active calls each. Each takes about 40
    # bytes a byte to parse and about 100 to write as a record, and the old
    # relay's peak was about 2.5 GiB, past its 2 GiB limit. The objects sit
    # outside the history so its digest chain does not slow the test.
    script = textwrap.dedent(
        """
        import resource, sys, threading, uuid
        from contextlib import ExitStack
        from pathlib import Path
        import httpx
        from seceng_common.relay.async_spool import AsyncRelaySpool
        from seceng_common.relay.capture import RelayCapture
        from seceng_common.relay.http import MAX_PARSED_REQUEST_BYTES, HostBudget, model_relay
        from seceng_common.relay.spool import RelaySpool
        from seceng_common.scrubber import Scrubber

        n = (MAX_PARSED_REQUEST_BYTES - 64) // 3
        body = b'{"model":"m","messages":[],"metadata":[' + b",".join([b"{}"] * n) + b"]}"
        assert len(body) <= MAX_PARSED_REQUEST_BYTES
        budget = HostBudget(max_connections=256, max_body_bytes=256 << 20, parse_wait=600)
        reply = b'{"id":"g","model":"m","choices":[],"usage":{"prompt_tokens":3}}'

        def upstream(request):
            request.read()
            return httpx.Response(200, content=iter([reply]))

        codes, sessions, spools, threads = [], [], [], []

        def call(path):
            transport = httpx.HTTPTransport(uds=str(path), retries=50)
            with httpx.Client(transport=transport, timeout=600) as client:
                codes.append(client.post("http://localhost/api/v1/chat/completions",
                                         content=body).status_code)

        with ExitStack() as stack:
            for name in ("one", "two"):
                step = Path(sys.argv[1]) / name / str(uuid.uuid4())
                step.mkdir(mode=0o700, parents=True)
                spools.append(step / "box.jsonl")
                spool = RelaySpool(spools[-1], Scrubber(["k"]), max_record_bytes=32 << 20)
                session = RelayCapture(
                    AsyncRelaySpool(
                        spool, max_record_bytes=32 << 20, record_slot=budget.record_slot
                    ),
                    role="r", conversation="c", key_name="k", attempt=1, max_active=8,
                    queue_size=16, max_chunk_bytes=1 << 20, max_request_bytes=16 << 20,
                    max_response_bytes=16 << 20, max_event_bytes=16 << 20, budget=budget,
                )
                sessions.append(session)
                path = stack.enter_context(model_relay(
                    api_key="k", transport=httpx.MockTransport(upstream), observer_factory=session,
                    observer_drain_timeout=600, budget=budget,
                ))
                threads += [threading.Thread(target=call, args=(path,)) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        results = [session.close(600) for session in sessions]
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
        print(codes.count(200), sum(r.drained for r in results), sum(r.dropped for r in results),
              peak, *spools)
        """
    )
    # The relay's unit sets the same allocator limit; without it each thread's
    # arena keeps its freed bodies.
    env = {**os.environ, "MALLOC_ARENA_MAX": "2"}
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=900,
        check=True,
        env=env,
    )
    served, drained, dropped, peak_mib, *spools = result.stdout.split()
    assert (int(served), int(drained), int(dropped)) == (16, 2, 0)
    # Every call was recorded whole: a short record would say it holds no content.
    lines = [line for spool in spools for line in Path(spool).read_bytes().splitlines()]
    assert len(lines) == 16 and not any(b'"content_recorded"' in line for line in lines)
    # Two slots' work and the bodies the host budget admits: under the unit's
    # MemoryHigh, three quarters of its 2 GiB limit.
    assert int(peak_mib) < 1536


@contextmanager
def _slots_taken(budget, count=2):
    """Hold ``count`` of the host's parse slots, as other boxes' long writes would."""
    taken, release = threading.Semaphore(0), threading.Event()

    def hold():
        with budget.record_slot():
            taken.release()
            release.wait(60)

    threads = [threading.Thread(target=hold) for _ in range(count)]
    for thread in threads:
        thread.start()
    for _ in threads:
        assert taken.acquire(timeout=5)
    try:
        yield
    finally:
        release.set()
        for thread in threads:
            thread.join(5)


def _listener(stack, tmp_path, name, budget, seen, *, limit=1 << 20):
    root = tmp_path / name
    root.mkdir(mode=0o700)
    step = str(uuid.uuid4())
    (root / step).mkdir(mode=0o700)
    spool = RelaySpool(root / step / "box.jsonl", Scrubber(["host-key"]), max_record_bytes=limit)
    session = RelayCapture(
        AsyncRelaySpool(spool, max_record_bytes=limit, record_slot=budget.record_slot),
        role="reviewer",
        conversation="review",
        key_name="patching-dev",
        attempt=1,
        max_active=8,
        queue_size=8,
        max_chunk_bytes=1 << 16,
        max_request_bytes=limit,
        max_response_bytes=limit,
        max_event_bytes=1 << 16,
        budget=budget,
    )

    def upstream(request):
        seen.append(request.read())
        return httpx.Response(
            200, headers={"content-type": "application/json"}, content=iter([_REPLY])
        )

    path = stack.enter_context(
        model_relay(
            api_key="host-key",
            transport=httpx.MockTransport(upstream),
            observer_factory=session,
            observer_drain_timeout=30,
            budget=budget,
        )
    )
    client = stack.enter_context(
        httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), timeout=60)
    )
    return client, session, root, step


def _records(session, root, step, limit=1 << 20):
    assert session.close(30).drained
    with read_spools(
        root, step, ["box.jsonl"], max_total_bytes=64 << 20, max_record_bytes=limit
    ) as records:
        return [record.payload for record in records]


def _timed_post(client, body):
    started = time.monotonic()
    response = client.post("http://localhost/api/v1/chat/completions", content=body)
    assert response.status_code == 200 and response.content == _REPLY
    return time.monotonic() - started


def test_a_model_call_is_forwarded_at_once_and_keeps_its_cost_while_the_slots_are_busy(tmp_path):
    # Other boxes' spool writers hold both slots, as they do under load. With the
    # default 30 s wait, a call that needed a slot would wait it out and then
    # lose its record's usage, cost and generation ID.
    budget = HostBudget(max_connections=8, max_body_bytes=64 << 20)
    seen = []
    with ExitStack() as stack:
        client, session, root, step = _listener(stack, tmp_path, "box", budget, seen)
        with _slots_taken(budget):
            elapsed = _timed_post(client, _BODY)
        assert elapsed < 5
    # Forwarded byte for byte: nothing was parsed or added on the way.
    assert seen == [_BODY]
    (payload,) = _records(session, root, step)
    assert payload.get("content_recorded", True) is True
    assert payload["messages"] == [{"role": "user", "content": "hi"}]
    assert payload["cost_usd"] == Decimal("0.001") and payload["generation_id"] == "gen"
    assert budget.counts()["parse_fallbacks"] == 0


def test_a_listener_that_saturates_the_slots_leaves_another_listeners_small_calls_alone(
    tmp_path,
):
    # One box floods 1 MiB calls of empty objects, each parsed and written in a
    # slot; another box's small calls take no slot, so neither wait nor lose cost.
    budget = HostBudget(max_connections=32, max_body_bytes=256 << 20, parse_wait=1)
    flood_body = (
        b'{"model":"m","messages":[],"metadata":[' + b",".join([b"{}"] * ((1 << 20) // 3)) + b"]}"
    )
    seen, latencies, saturated = [], [], []
    stop = threading.Event()
    with ExitStack() as stack:
        flood, *_ = _listener(stack, tmp_path, "flood", budget, seen, limit=4 << 20)
        client, session, root, step = _listener(stack, tmp_path, "box", budget, seen)

        def flooder():
            while not stop.is_set():
                flood.post("http://localhost/api/v1/chat/completions", content=flood_body)

        def sample():
            while not stop.is_set():
                saturated.append(budget._free == 0)
                time.sleep(0.005)

        threads = [threading.Thread(target=flooder) for _ in range(4)]
        threads.append(threading.Thread(target=sample))
        for thread in threads:
            thread.start()
        try:
            time.sleep(1)
            for _ in range(5):
                latencies.append(_timed_post(client, _BODY))
                time.sleep(0.1)
        finally:
            stop.set()
            for thread in threads:
                thread.join(60)
    # The flood kept both slots taken for much of the time, and no small call waited for one.
    assert sum(saturated) > len(saturated) // 10
    assert max(latencies) < 2
    payloads = _records(session, root, step)
    assert len(payloads) == 5
    assert all(payload.get("content_recorded", True) for payload in payloads)
    assert [payload["cost_usd"] for payload in payloads] == [Decimal("0.001")] * 5


def test_every_listener_waits_on_the_same_two_slots_for_a_large_record(tmp_path):
    budget = HostBudget(max_connections=8, max_body_bytes=64 << 20, parse_wait=0.2)
    history = [{"role": "user", "content": "x" * SMALL_PARSE_BYTES}]
    large = json.dumps({"model": "m", "messages": history}).encode()
    seen = []
    with ExitStack() as stack:
        boxes = [_listener(stack, tmp_path, name, budget, seen) for name in ("one", "two")]
        with _slots_taken(budget):
            for client, *_ in boxes:
                _timed_post(client, large)
            # Each box's recorder waited on the slots another parse held.
            deadline = time.monotonic() + 5
            while budget.counts()["parse_fallbacks"] < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
        for client, *_ in boxes:
            _timed_post(client, large)
    for _, session, root, step in boxes:
        payloads = _records(session, root, step)
        # Briefly while the slots were taken, still with the cost; whole after.
        assert [payload.get("content_recorded", True) for payload in payloads] == [False, True]
        assert [payload["cost_usd"] for payload in payloads] == [Decimal("0.001")] * 2
    assert budget.counts()["parse_fallbacks"] == 2
    assert seen == [large] * 4


def _waiter(budget, order, name, priority=None, *, record=False):
    def wait():
        with budget.record_slot(priority) if record else budget.parsing(priority) as held:
            order.append((name, held))

    thread = threading.Thread(target=wait)
    thread.start()
    return thread


def _waiting(budget, count):
    deadline = time.monotonic() + 5
    while sum(budget._waiting.values()) < count:
        assert time.monotonic() < deadline
        time.sleep(0.01)


def test_a_sandbox_being_deregistered_takes_the_next_free_slot_ahead_of_other_boxes():
    budget = HostBudget(max_connections=8, max_body_bytes=64 << 20, parse_slots=1, parse_wait=10)
    order, release = [], threading.Event()
    draining = budget.priority()

    taken = threading.Event()

    def holder():
        with budget.record_slot():
            taken.set()
            release.wait(10)

    threads = [threading.Thread(target=holder)]
    threads[0].start()
    assert taken.wait(5)
    # Two other boxes wait first; then the draining sandbox's writer and recorder.
    threads += [_waiter(budget, order, "other-1", record=True), _waiter(budget, order, "other-2")]
    _waiting(budget, 2)
    threads += [
        _waiter(budget, order, "draining-write", draining, record=True),
        _waiter(budget, order, "draining-parse", draining),
    ]
    _waiting(budget, 4)
    # Set after they started waiting: they go first all the same.
    draining.set()
    release.set()
    for thread in threads:
        thread.join(10)
    assert {name for name, _ in order[:2]} == {"draining-write", "draining-parse"}
    assert sorted(name for name, _ in order[2:]) == ["other-1", "other-2"]
    assert all(held in (None, True) for _, held in order)


def test_other_boxes_take_turns_again_once_the_draining_sandbox_is_done():
    budget = HostBudget(max_connections=8, max_body_bytes=64 << 20, parse_slots=1, parse_wait=0.3)
    draining = budget.priority()
    draining.set()
    order = []
    with budget.record_slot():
        waiter = _waiter(budget, order, "draining", draining)
        _waiting(budget, 1)
        other = _waiter(budget, order, "other")
        _waiting(budget, 2)
    waiter.join(5)
    other.join(5)
    # A set priority with no wait left holds nobody back.
    assert order == [("draining", True), ("other", True)]
    with budget.parsing() as held:
        assert held
