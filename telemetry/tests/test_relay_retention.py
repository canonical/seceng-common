"""A sweep deletes only old unlocked, private spool files."""

import fcntl
import os
import time
import uuid

from seceng_common.relay.retention import SEVEN_DAYS_SECONDS, sweep_unclaimed
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber


def test_sweeper_preserves_active_new_unrelated_and_symlink_paths(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step = root / str(uuid.uuid4())
    step.mkdir(mode=0o700)
    old = step / "abandoned.jsonl"
    old.write_text("old")
    active = step / "active.jsonl"
    spool = RelaySpool(active, Scrubber(), max_record_bytes=1000)
    assert spool.append({"item": 1})
    fresh = step / "fresh.jsonl"
    fresh.write_text("new")
    other = step / "unrelated.txt"
    other.write_text("preserve")
    target = tmp_path / "external"
    target.write_text("external")
    link = step / "link.jsonl"
    link.symlink_to(target)
    now = time.time()
    old_time = now - SEVEN_DAYS_SECONDS - 1
    os.utime(old, (old_time, old_time))
    os.utime(active, (old_time, old_time))
    result = sweep_unclaimed(root, now=now)
    assert result.removed == 1
    assert not old.exists()
    assert active.exists() and fresh.exists() and other.exists()
    assert link.is_symlink() and target.read_text() == "external"
    assert spool.close()
    assert sweep_unclaimed(root, now=now).removed == 1
    assert not active.exists()


def test_sweeper_respects_a_merge_reader_lock_and_ignores_unsafe_directories(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step = root / str(uuid.uuid4())
    step.mkdir(mode=0o700)
    path = step / "candidate.jsonl"
    path.write_text("keep")
    now = time.time()
    os.utime(path, (now - SEVEN_DAYS_SECONDS - 1,) * 2)
    with path.open("rb") as reader:
        fcntl.flock(reader.fileno(), fcntl.LOCK_SH)
        assert sweep_unclaimed(root, now=now).removed == 0
        assert path.exists()
    step.chmod(0o777)
    result = sweep_unclaimed(root, now=now)
    assert result.removed == 0 and result.errors == 1 and path.exists()
    step.chmod(0o700)
    assert sweep_unclaimed(root, now=now).removed == 1


def test_missing_root_and_root_symlink_are_not_followed(tmp_path):
    assert sweep_unclaimed(tmp_path / "missing").removed == 0
    target = tmp_path / "target"
    target.mkdir()
    root = tmp_path / "steps"
    root.symlink_to(target, target_is_directory=True)
    assert sweep_unclaimed(root).errors == 1


def test_invalid_clock_cannot_remove_fresh_files(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step = root / str(uuid.uuid4())
    step.mkdir(mode=0o700)
    path = step / "new.jsonl"
    path.write_text("preserve")
    for timestamp in (float("nan"), float("inf"), True):
        assert sweep_unclaimed(root, now=timestamp).errors == 1
        assert path.exists()


def test_read_only_inventory_counts_only_unlocked_unclaimed_spools(tmp_path):
    step = tmp_path / str(uuid.uuid4())
    step.mkdir(mode=0o700)
    (step / "free.jsonl").touch()
    (step / "old.jsonl").touch()
    os.utime(step / "old.jsonl", (1, 1))
    writer = RelaySpool(step / "active.jsonl", Scrubber(), max_record_bytes=1000)
    with (step / "read.jsonl").open("wb") as reader:
        fcntl.flock(reader, fcntl.LOCK_SH)
        result = sweep_unclaimed(tmp_path, remove_expired=False)
        assert (result.errors, result.removed, result.unclaimed) == (0, 0, 2)
        assert writer.close()
        result = sweep_unclaimed(tmp_path)
        assert (result.errors, result.removed, result.unclaimed) == (0, 1, 2)


def test_an_empty_step_directory_is_removed_only_once_past_retention(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    old = time.time() - SEVEN_DAYS_SECONDS - 60
    expired = root / str(uuid.uuid4())
    recent = root / str(uuid.uuid4())
    occupied = root / str(uuid.uuid4())
    for directory in (expired, recent, occupied):
        directory.mkdir(mode=0o700)
    fresh = occupied / "fresh.jsonl"
    fresh.write_text("{}\n")
    fresh.chmod(0o600)
    for directory in (expired, occupied):
        os.utime(directory, (old, old))
    assert sweep_unclaimed(root, remove_expired=False).removed_directories == 0
    assert expired.exists()
    result = sweep_unclaimed(root)
    assert result.removed_directories == 1 and result.errors == 0
    assert not expired.exists() and recent.exists() and occupied.exists()


def test_a_late_spool_is_swept_like_any_unclaimed_spool(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step = root / str(uuid.uuid4())
    step.mkdir(mode=0o700)
    # The longest sandbox name's late spool too: its step directory must empty.
    late = [step / "box.late.jsonl", step / ("x" * 128 + ".late.jsonl")]
    for path in late:
        path.write_text("late")
    now = time.time()
    old_time = now - SEVEN_DAYS_SECONDS - 1
    for path in (*late, step):
        os.utime(path, (old_time, old_time))
    result = sweep_unclaimed(root, now=now)
    assert result.removed == 2 and not any(path.exists() for path in late)
