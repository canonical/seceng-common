"""Tests for bounded, asynchronous relay recording."""

import fcntl
import json
import os
import tempfile
import threading
import time
import unittest
from decimal import Decimal
from functools import partial
from pathlib import Path
from unittest.mock import patch

from seceng_common.relay import spool as spool_module
from seceng_common.relay.async_spool import DEFAULT_QUEUED_BYTES, AsyncRelaySpool
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber


def _blocked(spool, entered, release):
    """Hold the writer in its first append until ``release`` is set."""
    append = spool.append

    def slow_append(record, *, sync=True):
        entered.set()
        if not release.wait(5):
            raise RuntimeError("test timed out")
        return append(record, sync=sync)

    return patch.object(spool, "append", side_effect=slow_append)


class AsyncRelaySpoolTests(unittest.TestCase):
    def test_provider_cost_remains_an_exact_json_number(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
            recorder = AsyncRelaySpool(spool, max_record_bytes=1024)
            self.assertTrue(recorder.submit(b'{"usage":{"cost":0.00000000123456789}}'))
            self.assertTrue(recorder.close(5))
            record = json.loads(path.read_text(), parse_float=Decimal)
            self.assertEqual(record["usage"]["cost"], Decimal("0.00000000123456789"))
            self.assertIsInstance(record["usage"]["cost"], Decimal)

    def test_queued_bytes_are_bounded_and_close_waits_for_durable_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(["secret-value"]), max_record_bytes=1024)
            entered, release = threading.Event(), threading.Event()
            with _blocked(spool, entered, release):
                recorder = AsyncRelaySpool(spool, max_record_bytes=1024, max_queued_bytes=40)
                self.assertTrue(recorder.submit(b'{"secret":"secret-value"}'))  # 25 bytes
                self.assertTrue(entered.wait(5))
                self.assertTrue(recorder.submit(b'{"id":2}'))  # 33 of 40 bytes queued
                self.assertFalse(recorder.submit(b'{"id":3}'))  # 41: dropped
                self.assertEqual(recorder.queued_bytes, 33)
                self.assertFalse(recorder.close(0))
                self.assertFalse(recorder.submit(b'{"id":4}'))
                release.set()
                self.assertTrue(recorder.close(5))
            self.assertEqual(recorder.dropped, 2)
            self.assertEqual(recorder.rejected, 2)
            self.assertEqual(recorder.queued_bytes, 0)
            self.assertEqual(
                [json.loads(line) for line in path.read_text().splitlines()],
                [{"secret": "[redacted]"}, {"id": 2}],
            )

    def test_a_burst_is_queued_whole_without_waiting_and_synced_once_per_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=4096)
            entered, release = threading.Event(), threading.Event()
            syncs = []
            fsync = os.fsync

            def counted(fd):
                syncs.append(fd)
                return fsync(fd)

            with _blocked(spool, entered, release), patch.object(spool_module.os, "fsync", counted):
                recorder = AsyncRelaySpool(spool, max_record_bytes=4096)
                self.assertTrue(recorder.submit(b'{"id":0}'))
                self.assertTrue(entered.wait(5))
                started = time.monotonic()
                accepted = [
                    recorder.submit(json.dumps({"id": i, "result": "x" * 2000}).encode())
                    for i in range(1, 301)
                ]
                # Never waits on the writer: the burst is queued while it is held.
                self.assertLess(time.monotonic() - started, 1.0)
                self.assertEqual(accepted, [True] * 300)
                release.set()
                self.assertTrue(recorder.close(10))
            rows = [json.loads(line)["id"] for line in path.read_text().splitlines()]
            self.assertEqual(rows, list(range(301)))
            self.assertEqual(recorder.dropped, 0)
            # The held first pass, then the burst in one more: not one sync per record.
            self.assertLessEqual(len(syncs), 3)

    def test_a_record_larger_than_the_bound_still_goes_in_alone(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
            recorder = AsyncRelaySpool(spool, max_record_bytes=1024, max_queued_bytes=16)
            self.assertTrue(recorder.submit(json.dumps({"result": "x" * 100}).encode()))
            self.assertTrue(recorder.close(5))
            self.assertEqual(recorder.dropped, 0)
        self.assertEqual(DEFAULT_QUEUED_BYTES, 64 * 1024 * 1024)

    def test_a_built_record_is_charged_its_stated_size(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
            entered, release = threading.Event(), threading.Event()
            with _blocked(spool, entered, release):
                recorder = AsyncRelaySpool(spool, max_record_bytes=1024, max_queued_bytes=100)
                self.assertTrue(recorder.submit_record({"id": 1}, 10))
                self.assertTrue(entered.wait(5))
                self.assertTrue(recorder.submit_record({"id": 2}, 80))
                self.assertFalse(recorder.submit_record({"id": 3}, 20))
                self.assertTrue(recorder.submit_record({"id": 4}))  # sized by serialising
                self.assertFalse(recorder.submit_record({"id": 5}, -1))
                release.set()
                self.assertTrue(recorder.close(5))
            self.assertEqual(
                [json.loads(line)["id"] for line in path.read_text().splitlines()], [1, 2, 4]
            )

    def test_a_cut_closes_the_spool_behind_what_was_written_for_its_owner_to_claim(self):
        for late in (True, False):
            with tempfile.TemporaryDirectory() as directory:
                path, late_path = Path(directory) / "box.jsonl", Path(directory) / "box.late.jsonl"
                recorder = AsyncRelaySpool(
                    RelaySpool(path, Scrubber(), max_record_bytes=1024),
                    max_record_bytes=1024,
                    late_spool=partial(RelaySpool, late_path, Scrubber(), max_record_bytes=1024)
                    if late
                    else None,
                )
                for value in range(3):
                    self.assertTrue(recorder.submit(json.dumps({"id": value}).encode()))
                self.assertTrue(recorder.wait_written(5))
                self.assertTrue(recorder.cut(5))
                # Synced, closed and unlocked: its owner can claim it while calls still run.
                with path.open("rb") as stream:
                    fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
                self.assertTrue(recorder.cut(5))
                self.assertTrue(recorder.submit(json.dumps({"id": 3}).encode()))
                self.assertTrue(recorder.close(5))
                self.assertEqual(
                    [json.loads(line)["id"] for line in path.read_text().splitlines()], [0, 1, 2]
                )
                # What comes after the cut goes beside it, or without a late spool is counted.
                if late:
                    self.assertEqual(json.loads(late_path.read_text())["id"], 3)
                self.assertEqual((late_path.exists(), recorder.dropped), (late, int(not late)))

    def test_a_cut_waits_for_the_record_in_hand_and_not_for_the_queue(self):
        append, writing = RelaySpool.append, threading.Event()

        def slow(spool, record, *, sync=True):
            writing.set()
            time.sleep(0.6)
            return append(spool, record, sync=sync)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "box.jsonl"
            late = partial(
                RelaySpool, Path(directory) / "box.late.jsonl", Scrubber(), max_record_bytes=1024
            )
            with patch.object(RelaySpool, "append", slow):
                recorder = AsyncRelaySpool(
                    RelaySpool(path, Scrubber(), max_record_bytes=1024),
                    max_record_bytes=1024,
                    late_spool=late,
                )
                for value in range(3):
                    self.assertTrue(recorder.submit(json.dumps({"id": value}).encode()))
                self.assertTrue(writing.wait(5))
                started = time.monotonic()
                self.assertTrue(recorder.cut(5))
                # One record's time, not the queue's: the two behind it go beside the spool.
                self.assertLess(time.monotonic() - started, 1.2)
                self.assertTrue(recorder.close(5))
            self.assertEqual(json.loads(path.read_text())["id"], 0)
            late_records = (Path(directory) / "box.late.jsonl").read_text().splitlines()
            self.assertEqual([json.loads(line)["id"] for line in late_records], [1, 2])

    def test_the_writer_starts_no_record_it_might_not_finish_before_the_cut_is_due(self):
        with tempfile.TemporaryDirectory() as directory:
            path, late_path = Path(directory) / "box.jsonl", Path(directory) / "box.late.jsonl"
            recorder = AsyncRelaySpool(
                RelaySpool(path, Scrubber(), max_record_bytes=4 << 20),
                max_record_bytes=4 << 20,
                late_spool=partial(RelaySpool, late_path, Scrubber(), max_record_bytes=4 << 20),
            )
            # Three seconds left: time for a small record, not for one of 2 MiB.
            recorder.cut_by(time.monotonic() + 3)
            self.assertTrue(recorder.submit(b'{"id": 0}'))
            self.assertTrue(recorder.submit(json.dumps({"id": 1, "pad": "x" * (2 << 20)}).encode()))
            self.assertTrue(recorder.wait_written(5) and recorder.was_cut)
            self.assertTrue(recorder.cut(0))
            self.assertEqual(json.loads(path.read_text())["id"], 0)
            self.assertTrue(recorder.close(5))
            self.assertEqual(json.loads(late_path.read_text())["id"], 1)

    def test_a_failed_sync_leaves_the_spool_unusable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)

            def failing(_fd):
                raise OSError("disk gone")

            with patch.object(spool_module.os, "fsync", failing):
                recorder = AsyncRelaySpool(spool, max_record_bytes=1024)
                self.assertTrue(recorder.submit(b'{"id":1}'))
                self.assertFalse(recorder.close(5))

    def test_invalid_records_and_failed_spool_are_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=12)
            recorder = AsyncRelaySpool(spool, max_record_bytes=100)
            self.assertTrue(recorder.submit(b'{"bad":NaN}'))
            self.assertTrue(recorder.submit(b'{"id":1,"id":2}'))
            self.assertTrue(recorder.submit(b'{"large":"a long value"}'))
            self.assertFalse(recorder.submit(b"x" * 101))
            self.assertTrue(recorder.close(5))
            self.assertEqual(recorder.dropped, 4)
            self.assertEqual(recorder.rejected, 1)
            self.assertEqual(path.read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()
