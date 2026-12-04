"""Health files are bounded, private and safe for concurrent readers."""

import json
import os
import stat
import threading
from datetime import UTC, datetime

from seceng_common.health import write_health_file


def test_snapshot_is_private_and_contains_only_explicit_fields(tmp_path):
    path = tmp_path / "health.json"
    previous = os.umask(0)
    try:
        assert write_health_file(
            path,
            preflight_ok=True,
            dependencies={"temporal": True},
            last_polls={"queue": datetime(2026, 11, 18, tzinfo=UTC)},
            last_step_outcome="success",
        )
    finally:
        os.umask(previous)
    report = json.loads(path.read_text())
    assert report["schema_version"] == "vmp.worker-health.v1"
    assert report["dependencies"] == {"temporal": True}
    assert report["last_polls"] == {"queue": "2026-11-18T00:00:00+00:00"}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_bad_snapshot_and_unwritable_destination_never_break_the_worker(tmp_path):
    path = tmp_path / "health.json"
    assert write_health_file(path, preflight_ok=True, dependencies={})
    original = path.read_bytes()
    assert not write_health_file(path, preflight_ok=True, dependencies={"bad key": True})
    assert not write_health_file(path, preflight_ok=True, dependencies={"temporal": 1})
    assert not write_health_file(
        path, preflight_ok=True, dependencies={}, last_step_outcome="prompt"
    )
    assert not write_health_file(
        path, preflight_ok=True, dependencies={}, last_polls={"q": datetime.now()}
    )
    assert path.read_bytes() == original
    assert not write_health_file(
        tmp_path / "absent" / "health.json", preflight_ok=True, dependencies={}
    )


def test_readers_never_observe_partial_snapshots(tmp_path):
    path = tmp_path / "health.json"
    assert write_health_file(path, preflight_ok=True, dependencies={})
    failures = []
    done = threading.Event()

    def publish():
        for i in range(100):
            if not write_health_file(
                path, preflight_ok=bool(i % 2), dependencies={"vmp_api": True}
            ):
                failures.append("write")
        done.set()

    thread = threading.Thread(target=publish)
    thread.start()
    while not done.is_set():
        try:
            assert json.loads(path.read_text())["schema_version"] == "vmp.worker-health.v1"
        except (ValueError, AssertionError):
            failures.append("read")
    thread.join()
    assert not failures
