"""The local relay control socket enforces peer and registration ownership."""

import contextlib
import json
import os
import socket
import uuid

import httpx
import pytest

from seceng_common.relay.client import RelayClient, RelayClientError
from seceng_common.relay.control import ControlError, ControlServer
from seceng_common.relay.registry import CaptureLimits, RelayRegistry


def _service(tmp_path, *, allowed_uid=None):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    private = tmp_path / "control"
    private.mkdir(mode=0o700)
    limits = CaptureLimits(4, 8, 8192, 8192, 8192, 8192, 8192)
    registry = RelayRegistry(
        root,
        api_key="host-secret",
        max_registrations=4,
        limits=limits,
        drain_timeout=3,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=iter([b"{}"]))),
    )
    path = private / "relay.sock"
    server = ControlServer(
        path,
        registry,
        allowed_uid=os.geteuid() if allowed_uid is None else allowed_uid,
        max_connections=4,
    )
    return server, path


def _request(path, value):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(str(path))
        client.sendall(json.dumps(value).encode() + b"\n")
        answer = bytearray()
        while not answer.endswith(b"\n"):
            try:
                chunk = client.recv(8192)
            except ConnectionResetError:
                return None
            if not chunk:
                return None
            answer.extend(chunk)
        return json.loads(answer)


def test_capability_controls_one_listener_and_spool(tmp_path):
    service, path = _service(tmp_path)
    service.start()
    try:
        assert path.stat().st_mode & 0o777 == 0o600
        step_uid = str(uuid.uuid4())
        registration = _request(
            path,
            {
                "op": "register",
                "step_uid": step_uid,
                "sandbox": "candidate",
                "role": "reviewer",
                "conversation": "candidate",
                "key_name": "dev",
                "attempt": 1,
            },
        )
        assert registration["ok"]
        assert os.path.exists(registration["socket"])
        assert _request(path, {"op": "deregister", "capability": "wrong"}) == {
            "ok": False,
            "error": "registration refused",
        }
        with httpx.Client(transport=httpx.HTTPTransport(uds=registration["socket"])) as client:
            assert (
                client.post(
                    "http://localhost/api/v1/chat/completions", json={"model": "m", "messages": []}
                ).status_code
                == 200
            )
        result = _request(path, {"op": "deregister", "capability": registration["capability"]})
        assert set(result) == {
            "ok",
            "observed",
            "dropped",
            "spool_dropped",
            "drained",
            "spool_usable",
        }
        assert result["ok"] and result["drained"] and result["spool_usable"]
        assert result["observed"] == 1 and not os.path.exists(registration["socket"])
        assert not _request(path, {"op": "deregister", "capability": registration["capability"]})[
            "ok"
        ]
        assert (tmp_path / "steps" / step_uid / "candidate.jsonl").exists()
    finally:
        service.close()
    assert not path.exists()


def test_wrong_peer_and_existing_or_unsafe_socket_are_rejected(tmp_path):
    service, path = _service(tmp_path, allowed_uid=os.geteuid() + 1)
    service.start()
    try:
        assert _request(path, {"op": "anything"}) is None
    finally:
        service.close()
    path.write_text("do not replace")
    with pytest.raises(ControlError, match="bind"):
        service.start()
    assert path.read_text() == "do not replace"
    path.unlink()
    path.parent.chmod(0o755)
    with pytest.raises(ControlError, match="unsafe"):
        service.start()


def test_malformed_and_oversized_messages_are_refused(tmp_path):
    service, path = _service(tmp_path)
    service.start()
    try:
        assert _request(path, {"op": "invalid", "private": "data"}) == {
            "ok": False,
            "error": "invalid request",
        }
        for message in (b'{"op":"x","op":"y"}\n', b"x" * 8193 + b"\n"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(3)
                client.connect(str(path))
                client.sendall(message)
                with contextlib.suppress(ConnectionResetError):
                    assert client.recv(1024) == b""
    finally:
        service.close()


def test_client_registers_and_drains_without_exposing_its_capability(tmp_path):
    service, path = _service(tmp_path)
    service.start()
    try:
        client = RelayClient(path, timeout=5)
        client.check_ready()
        registration = client.register(
            step_uid=str(uuid.uuid4()),
            sandbox="candidate",
            role="reviewer",
            conversation="candidate",
            key_name="dev",
            attempt=1,
        )
        assert registration.capability not in repr(registration)
        result = client.deregister(registration)
        assert result.drained and result.spool_usable and result.sink_rejections == 0
        with pytest.raises(RelayClientError, match="failed"):
            client.deregister(registration)
    finally:
        service.close()
    with pytest.raises(RelayClientError):
        client.check_ready()


def test_readiness_rejects_missing_capture_capabilities(tmp_path, monkeypatch):
    client = RelayClient(tmp_path / "relay.sock", timeout=2)
    monkeypatch.setattr(client, "_request", lambda _value: {"ok": True, "features": []})
    with pytest.raises(RelayClientError, match="capabilities"):
        client.check_ready()


def test_client_falls_back_to_legacy_control_without_guessing_rejection_counts(
    tmp_path, monkeypatch
):
    client = RelayClient(tmp_path / "relay.sock", timeout=2)
    requests = []

    def legacy(request):
        requests.append(request)
        if request["op"] == "capabilities":
            raise RelayClientError("legacy peer")
        if request["op"] == "register":
            return {"ok": True, "socket": "/tmp/relay.sock", "capability": "a" * 43}
        return {
            "ok": True,
            "observed": 1,
            "dropped": 1,
            "spool_dropped": 1,
            "drained": True,
            "spool_usable": True,
        }

    monkeypatch.setattr(client, "_request", legacy)
    registration = client.register(
        step_uid=str(uuid.uuid4()),
        sandbox="candidate",
        role="reviewer",
        conversation="candidate",
        key_name="dev",
        attempt=1,
    )
    result = client.deregister(registration)
    assert result.sink_rejections is None
    assert requests[-1] == {"op": "deregister", "capability": "a" * 43}


def test_negotiated_rejections_report_recording_thread_failure(tmp_path, monkeypatch):
    service, path = _service(tmp_path)
    service.start()
    try:

        def unavailable(*args, **kwargs):
            raise RuntimeError("recorder unavailable")

        monkeypatch.setattr("seceng_common.relay.registry.AsyncRelaySpool", unavailable)
        client = RelayClient(path, timeout=5)
        registration = client.register(
            step_uid=str(uuid.uuid4()),
            sandbox="candidate",
            role="reviewer",
            conversation="candidate",
            key_name="dev",
            attempt=1,
        )
        assert registration.extended_counts
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(registration.socket))) as http:
            assert (
                http.post(
                    "http://localhost/api/v1/chat/completions", json={"model": "m", "messages": []}
                ).status_code
                == 200
            )
        result = client.deregister(registration)
        assert result.drained and not result.spool_usable
        assert result.dropped == result.spool_dropped == result.sink_rejections == 1
    finally:
        service.close()


def test_client_rejects_malformed_responses_and_invalid_timeouts(tmp_path, monkeypatch):
    path = tmp_path / "relay.sock"
    for timeout in (0, -1, float("inf"), float("nan"), True):
        with pytest.raises(ValueError):
            RelayClient(path, timeout=timeout)
    client = RelayClient(path, timeout=2)
    with pytest.raises(RelayClientError, match="failed"):
        client.register(
            step_uid=str(uuid.uuid4()),
            sandbox="candidate",
            role="reviewer",
            conversation="candidate",
            key_name="dev",
            attempt=1,
        )
    monkeypatch.setattr(
        client, "_request", lambda _: {"ok": True, "socket": "relative", "capability": "secret"}
    )
    with pytest.raises(RelayClientError, match="invalid"):
        client.register(
            step_uid=str(uuid.uuid4()),
            sandbox="candidate",
            role="reviewer",
            conversation="candidate",
            key_name="dev",
            attempt=1,
        )


def test_control_metrics_report_aggregate_wire_results_only(tmp_path):
    service, path = _service(tmp_path)
    service.start()
    try:
        registration = _request(
            path,
            {
                "op": "register",
                "step_uid": str(uuid.uuid4()),
                "sandbox": "candidate",
                "role": "reviewer",
                "key_name": "dev",
                "conversation": "private-fixture",
                "attempt": 1,
            },
        )
        assert registration["ok"]
        with httpx.Client(transport=httpx.HTTPTransport(uds=registration["socket"])) as client:
            assert (
                client.post(
                    "http://localhost/api/v1/chat/completions", json={"messages": []}
                ).status_code
                == 200
            )
            assert (
                client.request(
                    "TRACE", "http://localhost/private-fixture?secret=private"
                ).status_code
                == 501
            )
        assert _request(path, {"op": "metrics"}) == {
            "ok": True,
            "calls": {"success": 1, "upstream_error": 0, "transport_error": 0, "refused": 1},
            "unclaimed": None,
        }
        assert _request(path, {"op": "metrics", "path": "private-fixture"})["ok"] is False
    finally:
        service.close()
