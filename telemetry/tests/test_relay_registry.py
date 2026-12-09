"""Per-sandbox relay registrations do not mix calls or reuse spools."""

import json
import os
import time
import uuid
from contextlib import contextmanager, suppress
from decimal import Decimal

import httpx
import pytest

from seceng_common.relay.http import SMALL_PARSE_BYTES, HostBudget
from seceng_common.relay.merge import read_spools
from seceng_common.relay.registry import CaptureLimits, RegistrationError, RelayRegistry


def _registry(root, upstream=None, max_registrations=2, budget=None, limit=8192, drain=3):
    return RelayRegistry(
        root,
        api_key="host-secret",
        max_registrations=max_registrations,
        limits=CaptureLimits(
            max_active=4,
            queue_size=8,
            max_chunk_bytes=8192,
            max_request_bytes=limit,
            max_response_bytes=limit,
            max_event_bytes=8192,
            max_record_bytes=limit,
        ),
        drain_timeout=drain,
        transport=httpx.MockTransport(upstream or (lambda request: httpx.Response(200))),
        budget=budget,
    )


def _register(registry, step_uid, sandbox, **overrides):
    return registry.register(
        step_uid=step_uid,
        sandbox=sandbox,
        role=overrides.get("role", "reviewer"),
        conversation=sandbox,
        key_name="development",
        attempt=1,
    )


def test_listeners_record_independent_sandboxes_and_refuse_spool_reuse(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    requests = []

    def upstream(request):
        requests.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=iter([b'{"id":"gen-1","choices":[],"usage":{"cost":0.000000000123456789}}']),
        )

    registry = _registry(root, upstream)
    step_uid = str(uuid.uuid4())
    a = _register(registry, step_uid, "candidate-a")
    b = _register(registry, step_uid, "candidate-b")
    assert a != b
    with pytest.raises(RegistrationError, match="already active"):
        _register(registry, step_uid, "candidate-a")
    for path in (a, b):
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
            response = client.post(
                "http://localhost/api/v1/chat/completions",
                headers={"authorization": "Bearer untrusted"},
                json={"model": "m", "messages": [{"role": "user", "content": "host-secret"}]},
            )
            assert response.status_code == 200
    assert all(request.headers["authorization"] == "Bearer host-secret" for request in requests)
    for sandbox in ("candidate-a", "candidate-b"):
        result = registry.deregister(step_uid=step_uid, sandbox=sandbox)
        assert (
            result.drained and result.spool_usable and result.observed == 1 and result.dropped == 0
        )
        with read_spools(
            root, step_uid, [f"{sandbox}.jsonl"], max_total_bytes=8192, max_record_bytes=8192
        ) as records:
            assert len(records) == 1
            assert records[0].payload["conversation"] == sandbox
            assert records[0].payload["cost_usd"] == Decimal("0.000000000123456789")
            assert "host-secret" not in repr(records[0].payload)
        with pytest.raises(RegistrationError, match="spool already exists"):
            _register(registry, step_uid, sandbox)
    assert registry.close() == ()


def test_every_registration_shares_the_hosts_parse_slots_and_a_small_call_needs_none(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    seen = []
    reply = b'{"id":"gen","choices":[],"usage":{"cost":0.25}}'

    def upstream(request):
        seen.append(request.read())
        return httpx.Response(
            200, headers={"content-type": "application/json"}, content=iter([reply])
        )

    budget = HostBudget(max_connections=8, max_body_bytes=4 << 20, parse_slots=1, parse_wait=0.2)
    written, record_slot = [], budget.record_slot

    @contextmanager
    def noted(priority=None):
        with record_slot(priority):
            written.append(True)
            yield

    budget.record_slot = noted
    registry = _registry(root, upstream, budget=budget, limit=1 << 20)
    step_uid = str(uuid.uuid4())
    path = _register(registry, step_uid, "candidate")
    small = b'{"model":"m","messages":[{"role":"user","content":"hi"}]}'
    history = [{"role": "user", "content": "x" * SMALL_PARSE_BYTES}]
    large = json.dumps({"model": "m", "messages": history}).encode()
    spool = root / step_uid / "candidate.jsonl"
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
        with budget.parsing() as held:
            assert held
            # Neither call waits for the slot to be forwarded, and both go as they came.
            assert client.post("http://localhost/api/v1/chat/completions", content=small)
            assert client.post("http://localhost/api/v1/chat/completions", content=large)
            assert seen == [small, large]
            # The small call is recorded whole without the slot; the large one
            # briefly, once its wait for the slot ends, still with its cost.
            deadline = time.monotonic() + 5
            while spool.read_bytes().count(b"\n") < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert registry.load()["parse_fallbacks"] == 1
        # With the slot free the large call is recorded whole, and written in the slot.
        assert client.post("http://localhost/api/v1/chat/completions", content=large)
    result = registry.deregister(step_uid=step_uid, sandbox="candidate")
    assert result.drained and result.observed == 3 and result.dropped == 0
    assert written == [True]
    with read_spools(
        root, step_uid, ["candidate.jsonl"], max_total_bytes=4 << 20, max_record_bytes=1 << 20
    ) as records:
        payloads = [record.payload for record in records]
    assert [payload.get("content_recorded", True) for payload in payloads] == [True, False, True]
    assert [payload["cost_usd"] for payload in payloads] == [Decimal("0.25")] * 3
    assert registry.close() == ()


def _cut_upstream(streaming, generating):
    """Answer at once, except a stream that runs until ``generating`` is set."""

    def upstream(request):
        if b'"stream":true' not in request.read():
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=iter([b'{"id":"gen-1","model":"m","choices":[],"usage":{"cost":0.1}}']),
            )

        def events():
            yield b'data: {"id":"gen-9","choices":[{"index":0,"delta":{"content":"a"}}]}\n\n'
            streaming.set()
            generating.wait(30)
            yield b'data: {"id":"gen-9","choices":[],"usage":{"cost":0.2}}\n\ndata: [DONE]\n\n'

        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=events())

    return upstream


def test_a_cut_sandbox_closes_its_spool_for_the_worker_and_writes_the_late_call_beside_it(
    tmp_path,
):
    import threading

    from seceng_common.relay.merge import SpoolReadError, claim_spools

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    streaming, generating = threading.Event(), threading.Event()
    registry = _registry(root, _cut_upstream(streaming, generating))
    step_uid = str(uuid.uuid4())
    path = _register(registry, step_uid, "box")
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
        for _ in range(3):
            assert client.post(
                "http://localhost/api/v1/chat/completions", content=b'{"model":"m","messages":[]}'
            ).is_success

    def late_call():
        with (
            suppress(httpx.HTTPError),
            httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), timeout=30) as client,
        ):
            client.post(
                "http://localhost/api/v1/chat/completions",
                content=b'{"model":"m","stream":true,"messages":[]}',
            )

    caller = threading.Thread(target=late_call)
    caller.start()
    try:
        assert streaming.wait(5)
        result = registry.deregister(step_uid=step_uid, sandbox="box")
        # Cut with a call still running, the spool is closed behind the three finished.
        assert not result.drained and result.spool_usable and result.observed == 4
        with claim_spools(
            root,
            step_uid,
            ["box.jsonl"],
            max_total_bytes=1 << 20,
            max_record_bytes=8192,
            durable_prefix=True,
        ) as claim:
            assert [record.payload["generation_id"] for record in claim.records] == ["gen-1"] * 3
            claim.acknowledge()
    finally:
        generating.set()
        caller.join(10)
    # The late call is recorded beside it, once it ends, and kept for recovery.
    deadline, payloads = time.monotonic() + 10, []
    while not payloads:
        assert time.monotonic() < deadline
        time.sleep(0.05)
        with (
            suppress(SpoolReadError),
            read_spools(
                root, step_uid, ["box.late.jsonl"], max_total_bytes=1 << 20, max_record_bytes=8192
            ) as records,
        ):
            payloads = [record.payload for record in records]
    assert [(p["generation_id"], p["cost_usd"]) for p in payloads] == [("gen-9", Decimal("0.2"))]
    assert not (root / step_uid / "box.jsonl").exists()
    assert registry.close() == ()


def _stream_in_flight(path):
    """Start a streaming call on the listener at ``path`` that runs until its upstream ends."""
    import threading

    def late_call():
        with (
            suppress(httpx.HTTPError),
            httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), timeout=60) as client,
        ):
            client.post(
                "http://localhost/api/v1/chat/completions",
                content=b'{"model":"m","stream":true,"messages":[]}',
            )

    caller = threading.Thread(target=late_call)
    caller.start()
    return caller


def _claimed(root, step_uid):
    from seceng_common.relay.merge import claim_spools

    with claim_spools(
        root,
        step_uid,
        ["box.jsonl"],
        max_total_bytes=1 << 30,
        max_record_bytes=1 << 20,
        durable_prefix=True,
    ) as claim:
        return [record.payload for record in claim.records]


def test_a_cut_while_the_writer_waits_for_a_busy_hosts_slot_claims_what_is_written(tmp_path):
    import threading

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    streaming, generating = threading.Event(), threading.Event()
    budget = HostBudget(max_connections=8, max_body_bytes=16 << 20)
    gate, entered, record_slot = threading.Event(), [], budget.record_slot

    @contextmanager
    def busy_host_slot(priority=None):
        # The third record waits for a slot, as writers do on a loaded host.
        entered.append(True)
        if len(entered) == 3:
            gate.wait(60)
        with record_slot(priority):
            yield

    budget.record_slot = busy_host_slot
    registry = _registry(
        root, _cut_upstream(streaming, generating), budget=budget, limit=1 << 20, drain=4
    )
    step_uid = str(uuid.uuid4())
    path = _register(registry, step_uid, "box")
    history = json.dumps([{"role": "user", "content": "x" * SMALL_PARSE_BYTES}]).encode()
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
        for _ in range(3):
            body = b'{"model":"m","messages":' + history + b"}"
            assert client.post("http://localhost/api/v1/chat/completions", content=body).is_success
    caller = _stream_in_flight(path)
    try:
        assert streaming.wait(5)
        started = time.monotonic()
        result = registry.deregister(step_uid=step_uid, sandbox="box")
        # Within the drain, and the spool is unlocked behind the two records written.
        assert time.monotonic() - started < 4
        assert not result.drained and result.spool_usable and result.observed == 4
        assert [p["generation_id"] for p in _claimed(root, step_uid)] == ["gen-1"] * 2
    finally:
        gate.set()
        generating.set()
        caller.join(10)
    deadline, payloads = time.monotonic() + 10, []
    while len(payloads) < 2:
        assert time.monotonic() < deadline
        time.sleep(0.05)
        with (
            suppress(Exception),
            read_spools(
                root,
                step_uid,
                ["box.late.jsonl"],
                max_total_bytes=1 << 30,
                max_record_bytes=1 << 20,
            ) as records,
        ):
            payloads = [record.payload for record in records]
    # The third finished call and the late one are kept beside it, for recovery.
    assert sorted(p["generation_id"] for p in payloads) == ["gen-1", "gen-9"]
    assert registry.close() == ()


def test_a_call_that_ended_just_before_the_cut_is_in_the_claim(tmp_path):
    import threading

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    streaming, generating = threading.Event(), threading.Event()
    budget = HostBudget(max_connections=8, max_body_bytes=16 << 20, parse_slots=1)
    registry = _registry(
        root, _cut_upstream(streaming, generating), budget=budget, limit=1 << 20, drain=6
    )
    step_uid = str(uuid.uuid4())
    path = _register(registry, step_uid, "box")
    caller = _stream_in_flight(path)
    taken, release = threading.Event(), threading.Event()

    def busy():
        # Another box's parse holds the host's one slot for a while.
        with budget.parsing():
            taken.set()
            release.wait(30)

    holder = threading.Thread(target=busy)
    holder.start()
    try:
        assert streaming.wait(5) and taken.wait(5)
        history = json.dumps([{"role": "user", "content": "x" * SMALL_PARSE_BYTES}]).encode()
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
            body = b'{"model":"m","messages":' + history + b"}"
            assert client.post("http://localhost/api/v1/chat/completions", content=body).is_success
        # Its record waits for the slot past the listener's two seconds for calls in flight.
        threading.Timer(2.5, release.set).start()
        started = time.monotonic()
        result = registry.deregister(step_uid=step_uid, sandbox="box")
        assert time.monotonic() - started < 6
        assert not result.drained and result.spool_usable and result.observed == 2
        (payload,) = _claimed(root, step_uid)
        assert payload["generation_id"] == "gen-1" and payload.get("content_recorded", True)
    finally:
        release.set()
        generating.set()
        caller.join(10)
        holder.join(10)
    assert registry.close() == ()


def test_a_sandbox_deregistered_on_a_busy_host_still_claims_every_finished_call(tmp_path):
    import threading

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    streaming, generating = threading.Event(), threading.Event()
    budget = HostBudget(max_connections=16, max_body_bytes=16 << 20, parse_slots=1, parse_wait=30)
    registry = _registry(
        root, _cut_upstream(streaming, generating), budget=budget, limit=1 << 20, drain=4
    )
    step_uid = str(uuid.uuid4())
    path = _register(registry, step_uid, "box")
    stop = threading.Event()

    def other_box():
        # Other boxes' writers keep the host's one slot busy, six of them always waiting.
        while not stop.is_set():
            with budget.record_slot():
                time.sleep(0.4)

    others = [threading.Thread(target=other_box) for _ in range(6)]
    for thread in others:
        thread.start()
    caller = None
    try:
        time.sleep(1)
        history = json.dumps([{"role": "user", "content": "x" * SMALL_PARSE_BYTES}]).encode()
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
            for _ in range(3):
                body = b'{"model":"m","messages":' + history + b"}"
                assert client.post(
                    "http://localhost/api/v1/chat/completions", content=body
                ).is_success
        caller = _stream_in_flight(path)
        assert streaming.wait(5)
        # Their records wait behind the other boxes' until deregistration puts them first.
        result = registry.deregister(step_uid=step_uid, sandbox="box")
    finally:
        stop.set()
        generating.set()
        for thread in others:
            thread.join(10)
        if caller is not None:
            caller.join(10)
    assert not result.drained and result.spool_usable and result.observed == 4
    payloads = _claimed(root, step_uid)
    assert [p["generation_id"] for p in payloads] == ["gen-1"] * 3
    assert all(p.get("content_recorded", True) for p in payloads)
    assert registry.close() == ()


def test_a_sandbox_name_may_not_be_another_sandboxs_late_spool(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    registry = _registry(root)
    with pytest.raises(RegistrationError):
        _register(registry, str(uuid.uuid4()), "box.late")
    assert registry.close() == ()


def test_invalid_identity_capacity_and_unsafe_directories(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    registry = _registry(root, max_registrations=1)
    step_uid = str(uuid.uuid4())
    for bad in ("../escape", ".", "a/b", ""):
        with pytest.raises(RegistrationError, match="identity"):
            _register(registry, step_uid, bad)
    with pytest.raises(RegistrationError, match="identity"):
        _register(registry, "not-a-uuid", "candidate")
    with pytest.raises(RegistrationError, match="identity"):
        _register(registry, step_uid, "candidate", role="../bad")
    assert not (root / step_uid).exists()
    _register(registry, step_uid, "one")
    with pytest.raises(RegistrationError, match="limit"):
        _register(registry, step_uid, "two")
    results = registry.close()
    assert len(results) == 1 and results[0].drained and results[0].spool_usable
    with pytest.raises(RegistrationError, match="closed"):
        _register(registry, step_uid, "later")
    root.chmod(0o755)
    with pytest.raises(RegistrationError, match="unsafe"):
        _register(_registry(root), str(uuid.uuid4()), "candidate")


def test_symlink_step_directory_is_rejected(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    step_uid = str(uuid.uuid4())
    (root / step_uid).symlink_to(outside, target_is_directory=True)
    with pytest.raises(RegistrationError, match="cannot create"):
        _register(_registry(root), step_uid, "candidate")
    assert list(outside.iterdir()) == []


def test_unavailable_spool_forwards_model_call_and_reports_dropped_record(tmp_path, monkeypatch):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    calls = []

    def upstream(request):
        calls.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=iter([b'{"id":"gen","choices":[],"usage":{"cost":0.01}}']),
        )

    registry = _registry(root, upstream)
    step_uid = str(uuid.uuid4())
    original_open = os.open

    def fail_spool(path, flags, *args, **kwargs):
        if path == "candidate.jsonl":
            raise OSError("private disk failure")
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr("seceng_common.relay.spool.os.open", fail_spool)
    socket = _register(registry, step_uid, "candidate")
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(socket))) as client:
        response = client.post(
            "http://localhost/api/v1/chat/completions",
            headers={"authorization": "Bearer placeholder"},
            json={"model": "m", "messages": [{"role": "user", "content": "hello"}]},
        )
    assert response.status_code == 200 and len(calls) == 1
    result = registry.deregister(step_uid=step_uid, sandbox="candidate")
    assert result.drained and not result.spool_usable
    assert result.observed == 1 and result.spool_dropped >= 1
    assert registry.close() == ()


def test_async_spool_start_failure_releases_spool_lock(tmp_path, monkeypatch):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    registry = _registry(
        root,
        lambda request: httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=iter([b'{"id":"gen","choices":[],"usage":{"cost":0.01}}']),
        ),
    )
    step_uid = str(uuid.uuid4())

    def fail_start(*args, **kwargs):
        raise RuntimeError("thread unavailable")

    monkeypatch.setattr("seceng_common.relay.registry.AsyncRelaySpool", fail_start)
    socket = _register(registry, step_uid, "candidate")
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(socket))) as client:
        response = client.post(
            "http://localhost/api/v1/chat/completions",
            json={"model": "m", "messages": [{"role": "user", "content": "hello"}]},
        )
    assert response.status_code == 200
    result = registry.deregister(step_uid=step_uid, sandbox="candidate")
    assert result.drained and not result.spool_usable
    assert result.observed == 1 and result.spool_dropped >= 1
    # The still-empty spool is retained but no failed setup keeps its lock.
    with read_spools(
        root, step_uid, ["candidate.jsonl"], max_total_bytes=8192, max_record_bytes=8192
    ) as records:
        assert records == ()
    assert registry.close() == ()


def test_a_slow_drain_never_blocks_another_registration(tmp_path, monkeypatch):
    import threading
    import time

    from seceng_common.relay.capture import RelayCapture

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    registry = _registry(root)
    step_uid = str(uuid.uuid4())
    _register(registry, step_uid, "slow")
    entered, release = threading.Event(), threading.Event()
    original = RelayCapture.close

    def slow_close(self, timeout):
        entered.set()
        release.wait(5)
        return original(self, timeout)

    monkeypatch.setattr(RelayCapture, "close", slow_close)
    worker = threading.Thread(
        target=registry.deregister, kwargs={"step_uid": step_uid, "sandbox": "slow"}
    )
    worker.start()
    try:
        assert entered.wait(5)
        started = time.monotonic()
        # The draining registration still holds its slot, so one more fits.
        _register(registry, step_uid, "fast")
        assert time.monotonic() - started < 1
        with pytest.raises(RegistrationError, match="limit"):
            _register(registry, step_uid, "third")
    finally:
        release.set()
        worker.join(5)
    monkeypatch.setattr(RelayCapture, "close", original)
    registry.deregister(step_uid=step_uid, sandbox="fast")
    assert registry.close() == ()


def test_a_drain_that_never_finishes_is_bounded_and_reported(tmp_path, monkeypatch, caplog):
    import time

    from seceng_common.relay import registry as registry_module
    from seceng_common.relay.capture import CaptureResult, RelayCapture

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    registry = _registry(root, max_registrations=1)
    step_uid = str(uuid.uuid4())
    _register(registry, step_uid, "stuck")
    stuck = CaptureResult(observed=0, dropped=0, spool_dropped=0, drained=False, spool_usable=False)
    calls = []

    def never(self, timeout):
        calls.append(timeout)
        return stuck

    monkeypatch.setattr(RelayCapture, "close", never)
    monkeypatch.setattr(registry_module, "_RETIRE_SECONDS", 0.3)
    with caplog.at_level("ERROR", logger="seceng_common.relay.registry"):
        assert not registry.deregister(step_uid=step_uid, sandbox="stuck").drained
        deadline = time.monotonic() + 5
        while (
            "relay registration never drained; its slot stays taken" not in caplog.messages
            and time.monotonic() < deadline
        ):
            time.sleep(0.05)
    assert "relay registration never drained; its slot stays taken" in caplog.messages
    settled = len(calls)
    time.sleep(0.3)
    assert len(calls) == settled
    # Its resources are still in use, so the slot is not handed out again.
    with pytest.raises(RegistrationError, match="limit"):
        _register(registry, step_uid, "next")


def test_a_call_still_in_flight_holds_deregistration_only_briefly(tmp_path):
    import threading
    import time

    from seceng_common.relay import registry as registry_module

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    entered, release = threading.Event(), threading.Event()

    def upstream(request):
        entered.set()
        release.wait(30)
        return httpx.Response(200, content=iter([b'{"choices":[]}']))

    # The spool drain may take its 20 s; a provider that never answers may not.
    registry = RelayRegistry(
        root,
        api_key="host-secret",
        max_registrations=2,
        limits=CaptureLimits(4, 8, 8192, 8192, 8192, 8192, 8192),
        drain_timeout=20,
        transport=httpx.MockTransport(upstream),
    )
    step_uid = str(uuid.uuid4())
    path = _register(registry, step_uid, "box")

    def call():
        with (
            suppress(httpx.HTTPError),
            httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), timeout=30) as client,
        ):
            client.post("http://localhost/api/v1/chat/completions", json={"messages": []})

    caller = threading.Thread(target=call)
    caller.start()
    try:
        assert entered.wait(5)
        started = time.monotonic()
        result = registry.deregister(step_uid=step_uid, sandbox="box")
        waited = time.monotonic() - started
        assert not result.drained
        assert waited < 3 * registry_module.INFLIGHT_SECONDS
    finally:
        release.set()
        caller.join(10)
    registry.close()


def test_writing_the_spool_gets_the_drain_timeout_left_after_calls_end(tmp_path, monkeypatch):
    """Local work is not held to the in-flight share: a slow write still drains whole."""
    from seceng_common.relay import registry as registry_module
    from seceng_common.relay.spool import RelaySpool

    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    monkeypatch.setattr(registry_module, "INFLIGHT_SECONDS", 0.2)
    original = RelaySpool.append

    def slow(self, record, *, sync=True):
        time.sleep(0.6)
        return original(self, record, sync=sync)

    monkeypatch.setattr(RelaySpool, "append", slow)
    registry = RelayRegistry(
        root,
        api_key="host-secret",
        max_registrations=2,
        limits=CaptureLimits(4, 8, 8192, 8192, 8192, 8192, 8192),
        drain_timeout=10,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200, headers={"content-type": "application/json"}, content=iter([b'{"choices":[]}'])
            )
        ),
    )
    try:
        step_uid = str(uuid.uuid4())
        path = _register(registry, step_uid, "box")
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), timeout=10) as client:
            for _ in range(2):
                response = client.post(
                    "http://localhost/api/v1/chat/completions", json={"messages": []}
                )
                assert response.status_code == 200
        result = registry.deregister(step_uid=step_uid, sandbox="box")
        assert result.drained and result.spool_usable
        assert (result.observed, result.dropped, result.spool_dropped) == (2, 0, 0)
    finally:
        registry.close()


def test_spools_are_prefix_encoded_and_bounded_by_configuration(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)

    def upstream(request):
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=iter([b'{"id":"gen","choices":[],"usage":{"cost":0.01}}']),
        )

    registry = RelayRegistry(
        root,
        api_key="host-secret",
        max_registrations=2,
        limits=CaptureLimits(
            max_active=4,
            queue_size=8,
            max_chunk_bytes=8192,
            max_request_bytes=65536,
            max_response_bytes=8192,
            max_event_bytes=8192,
            max_record_bytes=8192,
            max_spool_bytes=16384,
        ),
        drain_timeout=3,
        transport=httpx.MockTransport(upstream),
    )
    step_uid = str(uuid.uuid4())
    socket = _register(registry, step_uid, "box")
    history = []
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(socket))) as client:
        for index in range(12):
            history.append({"role": "user", "content": f"turn {index} " + "x" * 1000})
            assert (
                client.post(
                    "http://localhost/api/v1/chat/completions",
                    json={"model": "m", "messages": history},
                ).status_code
                == 200
            )
    result = registry.deregister(step_uid=step_uid, sandbox="box")
    assert result.drained and result.spool_usable
    # Full histories pass the 16 KiB spool cap within five calls, and the
    # record cap by the eighth; deltas of about 2 KiB fit eight calls.
    lines = (root / step_uid / "box.jsonl").read_text().splitlines()
    assert 7 <= len(lines) < 12 and result.spool_dropped == 12 - len(lines)
    with read_spools(
        root, step_uid, ["box.jsonl"], max_total_bytes=16384, max_record_bytes=8192
    ) as records:
        assert [len(record.payload["messages"]) for record in records] == list(
            range(1, len(lines) + 1)
        )
    assert registry.close() == ()
