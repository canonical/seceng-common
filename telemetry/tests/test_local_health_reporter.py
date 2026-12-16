"""The local file continues to refresh without an API heartbeat."""

import json
import threading
from pathlib import Path

import pytest

from seceng_common.health import LocalHealthReporter


def test_only_allowed_content_free_fields_reach_the_file(tmp_path):
    path = tmp_path / "health.json"
    report = {
        "preflight_ok": True,
        "dependencies": {"temporal": True},
        "last_error_class": "TimeoutError",
        "prompt": "private fixture content",
    }
    reporter = LocalHealthReporter(path, lambda: report)
    assert reporter.write_once()
    stored = json.loads(path.read_text())
    assert stored["schema_version"] == "vmp.worker-health.v1"
    assert stored["preflight_ok"] is True
    assert stored["dependencies"] == {"temporal": True}
    assert stored["last_error_class"] == "TimeoutError"
    assert "private fixture content" not in path.read_text()
    assert path.stat().st_mode & 0o777 == 0o600
    # A name outside the shared grammar is written as Other; the file keeps updating.
    report["last_error_class"] = "private error content"
    assert reporter.write_once()
    assert json.loads(path.read_text())["last_error_class"] == "Other"
    assert "private error content" not in path.read_text()


def test_background_failure_is_isolated_and_stop_is_bounded(tmp_path):
    started, release = threading.Event(), threading.Event()

    def snapshot():
        started.set()
        assert release.wait(5)
        return {"preflight_ok": False, "dependencies": {}}

    reporter = LocalHealthReporter(tmp_path / "health.json", snapshot)
    reporter.start()
    reporter.start()
    assert started.wait(5)
    assert not reporter.stop(0)
    release.set()
    assert reporter.stop(5)


@pytest.mark.parametrize("interval", [0, -1, float("nan"), float("inf")])
def test_invalid_configuration_is_refused(tmp_path, interval):
    with pytest.raises(ValueError):
        LocalHealthReporter(tmp_path / "health.json", lambda: {}, interval_seconds=interval)
    with pytest.raises(ValueError):
        LocalHealthReporter(Path("relative"), lambda: {})


def test_missing_parent_and_broken_callback_do_not_raise(tmp_path):
    reporter = LocalHealthReporter(tmp_path / "missing" / "health.json", lambda: {})
    assert not reporter.write_once()


def test_iso_poll_timestamps_are_preserved_in_health_file(tmp_path):
    path = tmp_path / "health.json"
    reporter = LocalHealthReporter(
        path,
        lambda: {
            "preflight_ok": True,
            "dependencies": {"temporal": True},
            "last_polls": {"queue": "2026-11-19T12:00:00+00:00"},
        },
    )
    assert reporter.write_once()
    assert json.loads(path.read_text())["last_polls"] == {"queue": "2026-11-19T12:00:00+00:00"}


def test_older_background_snapshot_cannot_overwrite_new_preflight_failure(tmp_path):
    captured = threading.Event()
    release = threading.Event()
    state = {"last_error_class": None}
    calls = 0

    def snapshot():
        nonlocal calls
        calls += 1
        error = state["last_error_class"]
        if calls == 1:
            captured.set()
            assert release.wait(5)
        return {"preflight_ok": False, "dependencies": {}, "last_error_class": error}

    path = tmp_path / "health.json"
    reporter = LocalHealthReporter(path, snapshot)
    reporter.start()
    assert captured.wait(5)
    state["last_error_class"] = "RuntimeError"

    # A competing synchronous write returns promptly instead of waiting on I/O.
    assert not reporter.write_once()
    assert not reporter.stop(0)
    release.set()
    assert reporter.stop(5)
    assert json.loads(path.read_text())["last_error_class"] == "RuntimeError"


def test_the_file_states_how_often_it_is_written_so_the_charm_owns_no_interval(tmp_path):
    path = tmp_path / "health.json"
    reporter = LocalHealthReporter(
        path, lambda: {"preflight_ok": True, "dependencies": {}}, interval_seconds=120
    )
    assert reporter.write_once()
    assert json.loads(path.read_text())["update_interval_seconds"] == 120
    fractional = LocalHealthReporter(
        path, lambda: {"preflight_ok": True, "dependencies": {}}, interval_seconds=0.25
    )
    assert fractional.write_once()
    assert json.loads(path.read_text())["update_interval_seconds"] == 1


def test_an_invalid_interval_is_never_written(tmp_path):
    from seceng_common.health import write_health_file

    path = tmp_path / "health.json"
    for invalid in (0, 86401, 1.5, True):
        assert not write_health_file(
            path, preflight_ok=True, dependencies={}, update_interval_seconds=invalid
        )
    assert not path.exists()


def test_the_file_counts_the_activities_running_now(tmp_path):
    path = tmp_path / "health.json"
    report = {"preflight_ok": True, "dependencies": {}, "in_flight": 3}
    reporter = LocalHealthReporter(path, lambda: report)
    assert reporter.write_once()
    # A charm shows the count while the worker drains for a restart.
    assert json.loads(path.read_text())["in_flight"] == 3
    for invalid in (-1, True, 2**31, "3"):
        report["in_flight"] = invalid
        assert not reporter.write_once()
        assert json.loads(path.read_text())["in_flight"] == 3


def test_the_file_carries_the_workers_activity_slots(tmp_path):
    from seceng_common.heartbeat import heartbeat_body
    from seceng_common.temporal_health import ActivityTracker

    path = tmp_path / "health.json"
    tracker = ActivityTracker()
    report = {"preflight_ok": True, "dependencies": {}, **tracker.snapshot()}
    reporter = LocalHealthReporter(path, lambda: report)
    assert reporter.write_once()
    # Unknown until the worker says: the charm then counts any running activity as full.
    assert "activity_slots" not in json.loads(path.read_text())
    tracker.set_activity_slots(2)
    report.update(tracker.snapshot())
    assert reporter.write_once()
    assert json.loads(path.read_text())["activity_slots"] == 2
    # VMP refuses a heartbeat with a field it does not know: the count stays local.
    assert "activity_slots" not in heartbeat_body(
        {**report, "worker": "fixture", "unit": "fixture/0"}, 60
    )
    for invalid in (0, -1, True, 2**31, "2"):
        with pytest.raises(ValueError):
            tracker.set_activity_slots(invalid)
        report["activity_slots"] = invalid
        assert not reporter.write_once()
        assert json.loads(path.read_text())["activity_slots"] == 2
