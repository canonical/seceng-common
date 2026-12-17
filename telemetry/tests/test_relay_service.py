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

from seceng_common.names import ATTRIBUTION
from seceng_common.relay.client import RelayClient, RelayClientError
from seceng_common.relay.retention import SEVEN_DAYS_SECONDS
from seceng_common.relay.service import (
    INVALID_SETTING_MESSAGES,
    ServiceConfigError,
    _report_health,
    parse_config,
)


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
        with pytest.raises(ServiceConfigError) as refused:
            parse_config(broken)
        assert refused.value.setting == name
    (tmp_path / "steps").chmod(0o755)
    with pytest.raises(ServiceConfigError) as refused:
        parse_config(env)
    assert refused.value.setting == "SECENG_RELAY_SPOOL_ROOT"


@pytest.mark.parametrize("setting", INVALID_SETTING_MESSAGES)
def test_every_setting_is_named_when_it_is_refused(tmp_path, setting):
    assert INVALID_SETTING_MESSAGES[setting] == f"relay setting {setting} is invalid"
    invalid = {
        "OPENROUTER_API_KEY": "",
        "OPENROUTER_KEY_NAME": "",
        "SECENG_RELAY_SPOOL_ROOT": "relative",
        "SECENG_RELAY_CONTROL_SOCKET": "relative",
    }.get(setting, "invalid")
    with pytest.raises(ServiceConfigError) as refused:
        parse_config(dict(_environment(tmp_path), **{setting: invalid}))
    assert refused.value.setting == setting


@pytest.mark.parametrize(
    "name", ["patching-staging", "patching-prod", "staging-worker", "team.key_2", "K" * 100]
)
def test_the_relay_takes_any_key_name_vmp_stores(tmp_path, name):
    config = parse_config(dict(_environment(tmp_path), OPENROUTER_KEY_NAME=name))
    assert config.key_name == name
    # Every registration records it, so its capture must take it too.
    assert ATTRIBUTION.fullmatch(name)


@pytest.mark.parametrize(
    "name",
    ["", "-lead", "_lead", ".lead", "a b", "a/b", "a:b", "a@b", "k" * 101, "n\u00e4me", "a\n"],
)
def test_an_unsafe_key_name_is_refused_by_its_setting(tmp_path, name):
    with pytest.raises(ServiceConfigError) as refused:
        parse_config(dict(_environment(tmp_path), OPENROUTER_KEY_NAME=name))
    assert refused.value.setting == "OPENROUTER_KEY_NAME"


def test_a_root_worker_may_control_a_relay_running_as_its_own_user(tmp_path, monkeypatch):
    env = _environment(tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: 4242)
    monkeypatch.setattr(
        "seceng_common.relay.service.private_directory", lambda info, owner=None: True
    )
    assert parse_config(dict(env, SECENG_RELAY_ALLOWED_UID="0")).allowed_uid == 0
    with pytest.raises(ServiceConfigError):
        parse_config(dict(env, SECENG_RELAY_ALLOWED_UID="1000"))


def test_every_lease_leaves_a_control_connection_free(tmp_path):
    env = _environment(tmp_path)
    for registrations, connections in (("4", "4"), ("4", "3")):
        broken = dict(
            env,
            SECENG_RELAY_MAX_REGISTRATIONS=registrations,
            SECENG_RELAY_MAX_CONNECTIONS=connections,
        )
        with pytest.raises(ServiceConfigError):
            parse_config(broken)


def test_host_budget_and_spool_cap_are_optional_bounded_settings(tmp_path):
    env = _environment(tmp_path)
    config = parse_config(env)
    assert config.max_host_connections == 256
    assert config.max_host_request_bytes == 256 * 1024 * 1024
    assert config.limits.max_spool_bytes == 256 * 1024 * 1024
    tuned = parse_config(
        dict(
            env,
            SECENG_RELAY_MAX_HOST_CONNECTIONS="32",
            SECENG_RELAY_MEMORY_MAX_BYTES=str(4 * 1024**3),
            SECENG_RELAY_MAX_SPOOL_BYTES="1048576",
        )
    )
    assert tuned.max_host_connections == 32
    # An eighth of the memory limit: 512 MiB of 4 GiB.
    assert tuned.max_host_request_bytes == 512 * 1024 * 1024
    assert tuned.limits.max_spool_bytes == 1024 * 1024
    for name in (
        "SECENG_RELAY_MAX_HOST_CONNECTIONS",
        "SECENG_RELAY_MEMORY_MAX_BYTES",
        "SECENG_RELAY_MAX_SPOOL_BYTES",
    ):
        for invalid in ("0", "-1", "1e3", ""):
            with pytest.raises(ServiceConfigError):
                parse_config(dict(env, **{name: invalid}))
    # The request budget is not set apart from the memory limit any more.
    assert parse_config(dict(env, SECENG_RELAY_MAX_HOST_REQUEST_BYTES="1")) == config
    # Two slots' work at the parse cap (800 MiB) and an eighth must fit in three quarters.
    smallest = parse_config(dict(env, SECENG_RELAY_MEMORY_MAX_BYTES=str(1280 * 1024**2)))
    assert smallest.max_host_request_bytes == 160 * 1024 * 1024
    for too_small in (1279 * 1024**2, 1024**3, 1024**3 - 1):
        with pytest.raises(ServiceConfigError):
            parse_config(dict(env, SECENG_RELAY_MEMORY_MAX_BYTES=str(too_small)))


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
    # Merged long ago: an empty step directory past retention goes too.
    empty_step = tmp_path / "steps" / str(uuid.uuid4())
    empty_step.mkdir(mode=0o700)
    os.utime(empty_step, (old, old))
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
        while (stale.exists() or empty_step.exists()) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not stale.exists() and not empty_step.exists()
        assert old_step.exists()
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
            "relay spools swept",
            "relay step directories swept",
            "relay service stopped",
        ]
        assert events[1]["count"] == events[2]["count"] == 1
        assert not path.exists()
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)


def test_a_relay_with_its_own_key_name_starts_and_stops(tmp_path, short_control):
    env = dict(_environment(tmp_path, short_control), OPENROUTER_KEY_NAME="staging-worker")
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
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)
    assert process.returncode == 0 and stderr == ""
    assert [json.loads(line)["message"] for line in stdout.splitlines()] == [
        "relay service started",
        "relay service stopped",
    ]


def test_a_relay_for_a_root_worker_reads_its_own_control_socket_as_up(tmp_path, short_control):
    # The worker runs as root; the relay runs as this test's user, as its own service user does.
    env = dict(
        _environment(tmp_path, short_control),
        SECENG_RELAY_ALLOWED_UID="0",
        SECENG_RELAY_HEALTH_FILE_ENABLED="1",
    )
    health = Path(short_control) / "relay-health.json"
    process = subprocess.Popen(
        [sys.executable, "-m", "seceng_common.relay.service"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10
        while not health.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        report = json.loads(health.read_bytes())
        # Two readiness checks: the first, and one after the next sweep.
        time.sleep(1.5)
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)
    assert report["preflight_ok"]
    assert report["dependencies"] == {"control_socket": True, "spool": True}
    assert process.returncode == 0 and stderr == ""
    assert [json.loads(line)["message"] for line in stdout.splitlines()] == [
        "relay service started",
        "relay service stopped",
    ]


@pytest.mark.parametrize(
    ("setting", "value"),
    [("SECENG_RELAY_QUEUE_SIZE", None), ("OPENROUTER_KEY_NAME", "fixture key/name")],
)
def test_process_names_an_invalid_setting_without_its_value(tmp_path, setting, value):
    env = _environment(tmp_path)
    if value is None:
        del env[setting]
    else:
        env[setting] = value
    result = subprocess.run(
        [sys.executable, "-m", "seceng_common.relay.service"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 1
    assert [json.loads(line)["message"] for line in result.stdout.splitlines()] == [
        f"relay setting {setting} is invalid",
        "relay service failed",
    ]
    assert result.stderr == ""
    assert "fixture-private-credential" not in result.stdout
    assert value is None or value not in result.stdout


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
