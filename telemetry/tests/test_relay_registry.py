"""Per-sandbox relay registrations do not mix calls or reuse spools."""

import os
import uuid
from decimal import Decimal

import httpx
import pytest

from seceng_common.relay.merge import read_spools
from seceng_common.relay.registry import CaptureLimits, RegistrationError, RelayRegistry


def _registry(root, upstream=None, max_registrations=2):
    return RelayRegistry(
        root,
        api_key="host-secret",
        max_registrations=max_registrations,
        limits=CaptureLimits(
            max_active=4,
            queue_size=8,
            max_chunk_bytes=8192,
            max_request_bytes=8192,
            max_response_bytes=8192,
            max_event_bytes=8192,
            max_record_bytes=8192,
        ),
        drain_timeout=3,
        transport=httpx.MockTransport(upstream or (lambda request: httpx.Response(200))),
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
