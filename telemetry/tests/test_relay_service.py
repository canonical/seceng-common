"""The relay process starts from explicit configuration and shuts down safely."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import pytest

from seceng_common.relay.client import RelayClient, RelayClientError
from seceng_common.relay.retention import SEVEN_DAYS_SECONDS
from seceng_common.relay.service import ServiceConfigError, _report_health, parse_config


@pytest.fixture
def short_control():
    with tempfile.TemporaryDirectory(prefix="seceng-control-") as directory:
        yield directory


def _environment(tmp_path, control_dir=None):
    spool = tmp_path / "steps"
    private = tmp_path / "control" if control_dir is None else Path(control_dir)
    spool.mkdir(mode=0o700)
    private.mkdir(mode=0o700, exist_ok=True)
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("UCT", None)
    env.pop("SECENG_RELAY_OTLP_ENDPOINT", None)
    env.update(
        {
            "OPENROUTER_API_KEY": "fixture-private-credential",
            "OPENROUTER_KEY_NAME": "patching-staging",
            "SECENG_RELAY_SPOOL_ROOT": str(spool),
            "SECENG_RELAY_CONTROL_SOCKET": str(private / "control.sock"),
            "SECENG_RELAY_ALLOWED_UID": str(os.geteuid()),
            "SECENG_RELAY_MAX_REGISTRATIONS": "2",
            "SECENG_RELAY_MAX_CONNECTIONS": "4",
            "SECENG_RELAY_DRAIN_SECONDS": "1",
            "SECENG_RELAY_SWEEP_SECONDS": "1",
            "SECENG_RELAY_MAX_ACTIVE": "4",
            "SECENG_RELAY_QUEUE_SIZE": "8",
            "SECENG_RELAY_MAX_CHUNK_BYTES": "8192",
            "SECENG_RELAY_MAX_REQUEST_BYTES": "8192",
            "SECENG_RELAY_MAX_RESPONSE_BYTES": "8192",
            "SECENG_RELAY_MAX_EVENT_BYTES": "8192",
            "SECENG_RELAY_MAX_RECORD_BYTES": "8192",
        }
    )
    return env


def test_configuration_needs_private_paths_and_explicit_bounds(tmp_path):
    env = _environment(tmp_path)
    config = parse_config(env)
    assert not config.health_file
    assert "fixture-private-credential" not in repr(config)
    for name, invalid in (
        ("SECENG_RELAY_ALLOWED_UID", str(os.geteuid() + 1)),
        ("SECENG_RELAY_MAX_ACTIVE", "0"),
        ("SECENG_RELAY_DRAIN_SECONDS", "301"),
        ("SECENG_RELAY_SPOOL_ROOT", "relative"),
        ("SECENG_RELAY_HEALTH_FILE_ENABLED", "yes"),
    ):
        broken = dict(env, **{name: invalid})
        with pytest.raises(ServiceConfigError):
            parse_config(broken)
    (tmp_path / "steps").chmod(0o755)
    with pytest.raises(ServiceConfigError):
        parse_config(env)


def test_process_serves_control_sweeps_stale_spools_and_stops_on_sigterm(tmp_path, short_control):
    env = _environment(tmp_path, short_control)
    env["SECENG_RELAY_HEALTH_FILE_ENABLED"] = "1"
    old_step = tmp_path / "steps" / str(uuid.uuid4())
    old_step.mkdir(mode=0o700)
    stale = old_step / "old.jsonl"
    stale.write_text("{}\n")
    stale.chmod(0o600)
    old = time.time() - SEVEN_DAYS_SECONDS - 60
    os.utime(stale, (old, old))
    path = Path(short_control) / "control.sock"
    process = subprocess.Popen(
        [sys.executable, "-m", "seceng_common.relay.service"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10
        while not path.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert path.exists(), "relay did not start"
        client = RelayClient(path, timeout=5)
        registration = client.register(
            step_uid=str(uuid.uuid4()),
            sandbox="candidate",
            role="reviewer",
            conversation="candidate",
            key_name="test",
            attempt=1,
        )
        result = client.deregister(registration)
        assert result.drained and result.spool_usable
        while stale.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not stale.exists()
        health = path.with_name("relay-health.json")
        while not health.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        report = json.loads(health.read_bytes())
        assert report["preflight_ok"] and report["dependencies"] == {
            "control_socket": True,
            "spool": True,
        }
        assert health.stat().st_mode & 0o777 == 0o600
        assert env["OPENROUTER_API_KEY"] not in health.read_text()
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0
        assert "fixture-private-credential" not in stdout + stderr
        assert stderr == ""
        events = [json.loads(line) for line in stdout.splitlines()]
        assert [event["message"] for event in events] == [
            "relay service started",
            "relay service stopped",
        ]
        assert not path.exists()
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)


def test_process_reports_missing_configuration_without_leaking_secrets(tmp_path):
    env = _environment(tmp_path)
    del env["SECENG_RELAY_QUEUE_SIZE"]
    result = subprocess.run(
        [sys.executable, "-m", "seceng_common.relay.service"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 1
    assert json.loads(result.stdout)["message"] == "relay service failed"
    assert result.stderr == ""
    assert "fixture-private-credential" not in result.stdout


def test_process_recovers_socket_after_unclean_exit_without_replacing_live_service(
    tmp_path, short_control
):
    env = _environment(tmp_path, short_control)
    path = Path(short_control) / "control.sock"

    def start():
        return subprocess.Popen(
            [sys.executable, "-m", "seceng_common.relay.service"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    first = start()
    second = None
    try:
        deadline = time.monotonic() + 10
        while not path.exists() and first.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert path.exists()
        collision = subprocess.run(
            [sys.executable, "-m", "seceng_common.relay.service"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert collision.returncode == 1 and first.poll() is None
        first.kill()
        first.communicate(timeout=10)
        assert path.exists()
        second = start()
        client = RelayClient(path, timeout=1)
        while time.monotonic() < deadline and second.poll() is None:
            try:
                registration = client.register(
                    step_uid=str(uuid.uuid4()),
                    sandbox="recovered",
                    role="reviewer",
                    conversation="recovered",
                    key_name="test",
                    attempt=1,
                )
                break
            except RelayClientError:
                time.sleep(0.02)
        else:
            pytest.fail("relay did not recover its control socket")
        assert client.deregister(registration).spool_usable
        second.send_signal(signal.SIGTERM)
        second.communicate(timeout=10)
        assert second.returncode == 0 and not path.exists()
    finally:
        for process in (first, second):
            if process is not None and process.poll() is None:
                process.kill()
                process.communicate(timeout=10)


@pytest.mark.parametrize("spool_ok", [False, True])
def test_relay_health_reports_unavailable_control(short_control, spool_ok):
    path = Path(short_control) / "missing.sock"
    _report_health(path, spool_ok)
    report = json.loads(path.with_name("relay-health.json").read_bytes())
    assert not report["preflight_ok"]
    assert report["dependencies"] == {"control_socket": False, "spool": spool_ok}
    assert report["last_error_class"] == "RelayPreflightFailed"
