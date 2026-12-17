"""The local relay control socket enforces peer and registration ownership."""

import contextlib
import json
import logging
import os
import socket
import time
import uuid

import httpx
import pytest

from seceng_common.relay import control
from seceng_common.relay.client import RelayClient, RelayClientError, RelayRegistration
from seceng_common.relay.control import ControlError, ControlServer
from seceng_common.relay.http import HostBudget
from seceng_common.relay.registry import CaptureLimits, RelayRegistry


def _service(tmp_path, *, allowed_uid=None, budget=None):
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
        budget=budget,
    )
    path = private / "relay.sock"
    server = ControlServer(
        path,
        registry,
        allowed_uid=os.geteuid() if allowed_uid is None else allowed_uid,
        # Above the registration limit: each registration holds one as its lease.
        max_connections=8,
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


def _register(path, step_uid, sandbox="candidate", conversation="candidate"):
    """Register over a raw connection and keep it open: the registration's lease."""
    lease = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    lease.settimeout(3)
    lease.connect(str(path))
    lease.sendall(
        json.dumps(
            {
                "op": "register",
                "step_uid": step_uid,
                "sandbox": sandbox,
                "role": "reviewer",
                "conversation": conversation,
                "key_name": "dev",
                "attempt": 1,
            }
        ).encode()
        + b"\n"
    )
    answer = bytearray()
    while not answer.endswith(b"\n"):
        chunk = lease.recv(8192)
        assert chunk
        answer.extend(chunk)
    return json.loads(answer), lease


def _fake_send(answer):
    """Stand in for the control socket; a held request gets a real, idle lease."""

    def send(value, *, hold, timeout=None):
        response = answer(value)
        if not hold:
            return response, None
        lease, peer = socket.socketpair()
        peer.close()
        return response, lease

    return send


def _wait_for(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.02)
    return condition()


def test_capability_controls_one_listener_and_spool(tmp_path):
    service, path = _service(tmp_path)
    service.start()
    try:
        assert path.stat().st_mode & 0o777 == 0o600
        step_uid = str(uuid.uuid4())
        registration, lease = _register(path, step_uid)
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
            "sink_rejections",
        }
        assert result["ok"] and result["drained"] and result["spool_usable"]
        assert result["observed"] == 1 and not os.path.exists(registration["socket"])
        assert not _request(path, {"op": "deregister", "capability": registration["capability"]})[
            "ok"
        ]
        assert (tmp_path / "steps" / step_uid / "candidate.jsonl").exists()
        lease.close()
    finally:
        service.close()
    assert not path.exists()


def test_a_closed_register_connection_reclaims_its_registration(tmp_path, caplog):
    """A worker that dies, restarts or loses the reply never leaks its registration."""
    service, path = _service(tmp_path)
    service.start()
    try:
        step_uid = str(uuid.uuid4())
        held = []
        # The limit is four: without reclaiming, the fifth registration is refused.
        for index in range(4):
            registration, lease = _register(path, step_uid, f"box{index}")
            assert registration["ok"]
            held.append((registration, lease))
        refused, extra = _register(path, step_uid, "box4")
        assert refused == {"ok": False, "error": "registration refused"}
        extra.close()
        with caplog.at_level(logging.WARNING, logger="seceng_common.relay.control"):
            registration, lease = held.pop(0)
            lease.close()
            assert _wait_for(lambda: not os.path.exists(registration["socket"]))
            assert _wait_for(
                lambda: (
                    "relay registration reclaimed: its worker connection closed" in caplog.messages
                )
            )
        # The slot is free, the capability is spent, and the spool is kept for recovery.
        again, again_lease = _register(path, step_uid, "box4")
        assert again["ok"]
        assert _request(path, {"op": "deregister", "capability": registration["capability"]}) == {
            "ok": False,
            "error": "registration refused",
        }
        assert (tmp_path / "steps" / step_uid / "box0.jsonl").exists()
        again_lease.close()
        for _registration, other in held:
            other.close()
    finally:
        service.close()


def test_a_client_lease_ends_with_its_process(tmp_path):
    service, path = _service(tmp_path)
    service.start()
    try:
        client = RelayClient(path, timeout=5)
        registration = client.register(
            step_uid=str(uuid.uuid4()),
            sandbox="candidate",
            role="reviewer",
            conversation="candidate",
            key_name="dev",
            attempt=1,
        )
        assert registration.lease is not None and registration.socket.exists()
        # What the kernel does to a SIGKILLed worker's sockets.
        registration.lease.close()
        assert _wait_for(lambda: not registration.socket.exists())
        with pytest.raises(RelayClientError):
            client.deregister(registration)
    finally:
        service.close()


def _stranger(monkeypatch, *taken):
    """Make every control peer look like a user that is neither of ``taken``."""
    uid = max(taken) + 1
    monkeypatch.setattr(control, "_peer_uid", lambda _connection: uid)


def test_the_control_socket_admits_its_worker_and_its_own_user_only(tmp_path, monkeypatch, caplog):
    from seceng_common.relay.service import _report_health

    relay = os.geteuid()
    # A root worker beside a relay that runs as its own user (another worker for a root relay).
    worker = 0 if relay else 1000
    service, path = _service(tmp_path, allowed_uid=worker)
    service.start()
    try:
        # The relay's own readiness check, as the kernel sees it: no peer is faked.
        _report_health(path, True)
        report = json.loads(path.with_name("relay-health.json").read_bytes())
        assert report["preflight_ok"]
        assert report["dependencies"] == {"control_socket": True, "spool": True}
        monkeypatch.setattr(control, "_peer_uid", lambda _connection: worker)
        assert _request(path, {"op": "registrations"}) == {"ok": True, "active": 0}
        _stranger(monkeypatch, relay, worker)
        with caplog.at_level(logging.WARNING, logger="seceng_common.relay.control"):
            assert _request(path, {"op": "registrations"}) is None
            assert _wait_for(lambda: "relay control: peer refused" in caplog.messages)
    finally:
        service.close()


@pytest.mark.parametrize("relay", [0, 4242])
def test_the_control_socket_admits_only_users_its_permissions_let_in(tmp_path, monkeypatch, relay):
    # parse_config takes the relay's own user or root as the worker: the socket's
    # 0700 directory and 0600 mode let in no one else, and neither does its peer check.
    monkeypatch.setattr(os, "geteuid", lambda: relay)
    for worker in {relay, 0}:
        path = tmp_path / f"{relay}-{worker}.sock"
        server = control._Server(path, None, worker, 1)
        try:
            assert server.allowed_uids == {relay, worker} <= {relay, 0}
        finally:
            server.server_close()


def test_a_refused_peer_is_logged(tmp_path, caplog, monkeypatch):
    service, path = _service(tmp_path)
    _stranger(monkeypatch, os.geteuid())
    service.start()
    try:
        with caplog.at_level(logging.WARNING, logger="seceng_common.relay.control"):
            assert _request(path, {"op": "anything"}) is None
            assert _wait_for(lambda: "relay control: peer refused" in caplog.messages)
    finally:
        service.close()


def test_a_refused_request_is_logged_without_content(tmp_path, caplog):
    service, path = _service(tmp_path)
    service.start()
    try:
        with caplog.at_level(logging.WARNING, logger="seceng_common.relay.control"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(path))
                client.sendall(b'{"op":"x","op":"private-content"}\n')
                with contextlib.suppress(ConnectionResetError):
                    client.recv(1024)
            assert _wait_for(lambda: "relay control: request refused" in caplog.messages)
        assert "private-content" not in caplog.text
    finally:
        service.close()


def test_wrong_peer_and_existing_or_unsafe_socket_are_rejected(tmp_path, monkeypatch):
    service, path = _service(tmp_path)
    _stranger(monkeypatch, os.geteuid())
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


def test_deregistration_waits_its_own_timeout_for_the_relay_to_drain(tmp_path):
    import threading

    path = tmp_path / "relay.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen()
    reply = {
        "ok": True,
        "observed": 1,
        "dropped": 0,
        "spool_dropped": 0,
        "drained": True,
        "spool_usable": True,
        "sink_rejections": 0,
    }

    def serve():
        # A relay that takes 1.5 s to answer, as one draining a spool does.
        with contextlib.suppress(OSError):
            while True:
                connection, _ = server.accept()
                with connection:
                    connection.recv(4096)
                    time.sleep(1.5)
                    with contextlib.suppress(OSError):
                        connection.sendall(json.dumps(reply).encode() + b"\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        registration = RelayRegistration(tmp_path / "box.sock", "c" * 43, None)
        quick = RelayClient(path, timeout=0.5)
        with pytest.raises(RelayClientError, match="failed"):
            quick.deregister(registration)
        patient = RelayClient(path, timeout=0.5, deregister_timeout=3)
        assert patient.deregister(registration).drained
        # Every other request keeps the short timeout.
        with pytest.raises(RelayClientError, match="failed"):
            patient.check_ready()
        for timeout in (0, float("nan"), 301):
            with pytest.raises(ValueError):
                RelayClient(path, timeout=1, deregister_timeout=timeout)
    finally:
        server.close()


def test_readiness_rejects_missing_capture_capabilities(tmp_path, monkeypatch):
    client = RelayClient(tmp_path / "relay.sock", timeout=2)
    monkeypatch.setattr(client, "_request", lambda _value: {"ok": True, "features": []})
    with pytest.raises(RelayClientError, match="capabilities"):
        client.check_ready()


def test_the_client_speaks_one_protocol_with_no_legacy_fallback(tmp_path, monkeypatch):
    """Nothing older was released: register asks once, and every reply carries the rejections."""
    client = RelayClient(tmp_path / "relay.sock", timeout=2)
    requests = []
    counts = {
        "ok": True,
        "observed": 1,
        "dropped": 1,
        "spool_dropped": 1,
        "drained": True,
        "spool_usable": True,
    }

    def peer(request):
        requests.append(request)
        if request["op"] == "register":
            return {"ok": True, "socket": "/tmp/relay.sock", "capability": "a" * 43}
        return answer

    monkeypatch.setattr(client, "_send", _fake_send(peer))
    registration = client.register(
        step_uid=str(uuid.uuid4()),
        sandbox="candidate",
        role="reviewer",
        conversation="candidate",
        key_name="dev",
        attempt=1,
    )
    assert [request["op"] for request in requests] == ["register"]
    # A reply without the rejection count is malformed, not a legacy peer.
    answer = counts
    with pytest.raises(RelayClientError, match="invalid"):
        client.deregister(registration)
    answer = {**counts, "sink_rejections": 0}
    assert client.deregister(registration).sink_rejections == 0
    assert requests[-1] == {"op": "deregister", "capability": "a" * 43}


def test_the_relay_refuses_the_cut_protocol_variants(tmp_path):
    service, path = _service(tmp_path)
    service.start()
    try:
        registration, lease = _register(path, str(uuid.uuid4()))
        for request in (
            {"op": "export_counts"},
            {
                "op": "deregister",
                "capability": registration["capability"],
                "include_sink_rejections": True,
            },
        ):
            assert _request(path, request) == {"ok": False, "error": "invalid request"}
        result = _request(path, {"op": "deregister", "capability": registration["capability"]})
        assert result["ok"] and result["sink_rejections"] == 0
        assert set(_request(path, {"op": "export_diagnostics"})) == {
            "ok",
            "otlp",
            "heartbeat",
            "log_fields_dropped",
        }
        lease.close()
    finally:
        service.close()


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
        client,
        "_send",
        _fake_send(lambda _: {"ok": True, "socket": "relative", "capability": "secret"}),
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
        registration, lease = _register(path, str(uuid.uuid4()), conversation="private-fixture")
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
        lease.close()
    finally:
        service.close()


def test_the_load_op_counts_what_the_host_budget_shed(tmp_path):
    budget = HostBudget(max_connections=8, max_body_bytes=1 << 20, parse_wait=0)
    service, path = _service(tmp_path, budget=budget)
    service.start()
    try:
        assert _request(path, {"op": "load"}) == {
            "ok": True,
            "parse_fallbacks": 0,
            "body_timeouts": 0,
            "listener_refusals": 0,
            "stream_fallbacks": 0,
        }
        with budget.parsing(), budget.parsing(), budget.parsing() as held:
            assert not held
        assert _request(path, {"op": "load"})["parse_fallbacks"] == 1
        assert _request(path, {"op": "load", "x": 1})["ok"] is False
    finally:
        service.close()


def test_the_registration_count_is_live_for_the_charm(tmp_path):
    service, path = _service(tmp_path)
    service.start()
    try:
        assert _request(path, {"op": "registrations"}) == {"ok": True, "active": 0}
        step_uid = str(uuid.uuid4())
        first, first_lease = _register(path, step_uid, "box0")
        _second, second_lease = _register(path, step_uid, "box1")
        assert _request(path, {"op": "registrations"}) == {"ok": True, "active": 2}
        assert _request(path, {"op": "deregister", "capability": first["capability"]})["ok"]
        assert _request(path, {"op": "registrations"}) == {"ok": True, "active": 1}
        # A worker that dies ends its registration too.
        second_lease.close()
        assert _wait_for(lambda: _request(path, {"op": "registrations"})["active"] == 0)
        assert _request(path, {"op": "registrations", "x": 1})["ok"] is False
        first_lease.close()
    finally:
        service.close()
