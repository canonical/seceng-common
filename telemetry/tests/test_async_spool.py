"""Tests for bounded, asynchronous relay recording."""

import json
import tempfile
import threading
import unittest
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber


class AsyncRelaySpoolTests(unittest.TestCase):
    def test_provider_cost_remains_an_exact_json_number(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=1024)
            recorder = AsyncRelaySpool(spool, queue_size=2, max_record_bytes=1024)
            self.assertTrue(recorder.submit(b'{"usage":{"cost":0.00000000123456789}}'))
            self.assertTrue(recorder.close(5))
            record = json.loads(path.read_text(), parse_float=Decimal)
            self.assertEqual(record["usage"]["cost"], Decimal("0.00000000123456789"))
            self.assertIsInstance(record["usage"]["cost"], Decimal)

    def test_queue_is_bounded_and_close_waits_for_durable_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(["secret-value"]), max_record_bytes=1024)
            entered = threading.Event()
            release = threading.Event()
            append = spool.append

            def slow_append(record):
                entered.set()
                if not release.wait(5):
                    raise RuntimeError("test timed out")
                return append(record)

            with patch.object(spool, "append", side_effect=slow_append):
                recorder = AsyncRelaySpool(spool, queue_size=1, max_record_bytes=1024)
                self.assertTrue(recorder.submit(b'{"secret":"secret-value"}'))
                self.assertTrue(entered.wait(5))
                self.assertTrue(recorder.submit(b'{"id":2}'))
                self.assertFalse(recorder.submit(b'{"id":3}'))
                self.assertFalse(recorder.close(0))
                self.assertFalse(recorder.submit(b'{"id":4}'))
                release.set()
                self.assertTrue(recorder.close(5))
            self.assertEqual(recorder.dropped, 2)
            self.assertEqual(recorder.rejected, 2)
            self.assertEqual(
                [json.loads(line) for line in path.read_text().splitlines()],
                [{"secret": "[redacted]"}, {"id": 2}],
            )

    def test_invalid_records_and_failed_spool_are_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spool"
            spool = RelaySpool(path, Scrubber(), max_record_bytes=12)
            recorder = AsyncRelaySpool(spool, queue_size=10, max_record_bytes=100)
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
