"""The relay spool appends scrubbed, durable records without failing a model call."""

import json
import os
import stat
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber


class RelaySpoolTests(unittest.TestCase):
    def test_total_limit_preserves_a_readable_bounded_spool(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            line_size = len(b'{"id":1}\n')
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024, max_total_bytes=line_size)
            self.assertTrue(spool.append({"id": 1}))
            self.assertFalse(spool.append({"id": 2}))
            self.assertTrue(spool.close())
            self.assertEqual(spool.dropped, 1)
            self.assertEqual(path.read_bytes(), b'{"id":1}\n')

    def test_invalid_total_limit_refuses_the_spool(self):
        with tempfile.TemporaryDirectory() as directory:
            for index, limit in enumerate((0, -1, True)):
                spool = RelaySpool(
                    Path(directory) / str(index),
                    Scrubber(),
                    max_record_bytes=1024,
                    max_total_bytes=limit,
                )
                self.assertFalse(spool.append({"id": 1}))
                self.assertFalse(spool.close())

    def test_private_redacted_records_are_fsynced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            old_umask = os.umask(0)
            try:
                spool = RelaySpool(path, Scrubber(["secret-value"]), max_record_bytes=1024)
            finally:
                os.umask(old_umask)
            with patch("seceng_common.relay.spool.os.fsync", wraps=os.fsync) as fsync:
                self.assertTrue(spool.append({"message": "secret-value", "id": 1}))
                self.assertTrue(spool.append({"id": 2}))
            self.assertEqual(fsync.call_count, 2)
            self.assertTrue(spool.close())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            records = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(records, [{"message": "[redacted]", "id": 1}, {"id": 2}])

    def test_existing_paths_are_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "existing"
            target.write_bytes(b"keep")
            link = Path(directory) / "link"
            link.symlink_to(target)
            for path in (target, link):
                with self.subTest(path=path):
                    spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
                    self.assertFalse(spool.append({"id": 1}))
                    self.assertFalse(spool.close())
                    self.assertEqual(target.read_bytes(), b"keep")

    def test_unsafe_or_symlinked_parent_never_receives_a_spool(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir(mode=0o700)
            alias = root / "alias"
            alias.symlink_to(target, target_is_directory=True)
            spool = RelaySpool(alias / "spool", Scrubber(), max_record_bytes=1024)
            self.assertFalse(spool.append({"value": "secret"}))
            self.assertFalse(spool.close())
            self.assertFalse((target / "spool").exists())
            target.chmod(0o777)
            spool = RelaySpool(target / "spool", Scrubber(), max_record_bytes=1024)
            self.assertFalse(spool.append({"value": "secret"}))
            self.assertFalse(spool.close())
            self.assertFalse((target / "spool").exists())

    def test_directory_entry_is_synced_and_failure_refuses_the_spool(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            with patch("seceng_common.relay.spool.os.fsync", wraps=os.fsync) as fsync:
                spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
            self.assertEqual(fsync.call_count, 1)
            self.assertTrue(spool.close())
            with patch("seceng_common.relay.spool.os.fsync", side_effect=OSError("disk failure")):
                failed = RelaySpool(Path(directory) / "failed", Scrubber(), max_record_bytes=1024)
            self.assertFalse(failed.append({"id": 1}))
            self.assertFalse(failed.close())

    def test_bad_record_drops_only_that_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=30)
            self.assertFalse(spool.append({"large": "x" * 100}))
            self.assertTrue(spool.append({"id": 1}))
            self.assertTrue(spool.close())
            self.assertEqual(spool.dropped, 1)
            self.assertEqual(json.loads(path.read_text()), {"id": 1})

    def test_fsync_failure_marks_spool_unusable_without_raising(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = RelaySpool(Path(directory) / "spool", Scrubber(), max_record_bytes=1024)
            with patch("seceng_common.relay.spool.os.fsync", side_effect=OSError("disk failure")):
                self.assertFalse(spool.append({"id": 1}))
            self.assertFalse(spool.append({"id": 2}))
            self.assertFalse(spool.close())
            self.assertEqual(spool.dropped, 2)

    def test_short_writes_complete_the_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
            write = os.write

            def short_write(fd, data):
                return write(fd, data[:2])

            with patch("seceng_common.relay.spool.os.write", side_effect=short_write):
                self.assertTrue(spool.append({"id": 123}))
            self.assertTrue(spool.close())
            self.assertEqual(json.loads(path.read_text()), {"id": 123})

    def test_partial_write_failure_marks_spool_unusable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
            write = os.write
            calls = 0

            def broken_write(fd, data):
                nonlocal calls
                calls += 1
                if calls == 1:
                    return write(fd, data[:2])
                raise OSError("disk failure")

            with patch("seceng_common.relay.spool.os.write", side_effect=broken_write):
                self.assertFalse(spool.append({"id": 123}))
            self.assertFalse(spool.close())
            self.assertEqual(spool.dropped, 1)

    def test_concurrent_records_are_complete_and_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda i: spool.append({"id": i}), range(30)))
            self.assertTrue(all(results))
            self.assertTrue(spool.close())
            self.assertEqual(
                {json.loads(line)["id"] for line in path.read_text().splitlines()}, set(range(30))
            )
