"""Tests for the provisional transcript reader."""

import gzip
import json
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from seceng_common.scrubber import Scrubber
from seceng_common.transcript.reader import read_transcript
from seceng_common.transcript.writer import TranscriptWriter


def raw_record(kind, seq):
    return {
        "schema_version": "vmp.transcript.v1",
        "seq": seq,
        "ts": "2026-11-18T00:00:00Z",
        "record_type": kind,
        "otel.trace_id": None,
    }


class ReaderTests(unittest.TestCase):
    def test_reads_and_reconstructs_writer_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            writer.emit("llm_call", {"conversation": "a", "messages": ["one"]})
            writer.emit("llm_call", {"conversation": "a", "messages": ["one", "two"]})
            self.assertTrue(writer.finish("success"))
            records = list(read_transcript(path, max_uncompressed_bytes=1024 * 1024))
            self.assertEqual(records[2]["messages"], ["one", "two"])
            self.assertEqual(records[-1]["record_type"], "outcome")

    def test_rejects_corrupt_order_and_missing_outcome(self):
        for records in (
            [raw_record("step_meta", 0)],
            [raw_record("step_meta", 0), raw_record("outcome", 0)],
            [raw_record("step_meta", 0), raw_record("outcome", 1), raw_record("decision", 2)],
            [raw_record("step_meta", 0), raw_record("truncated", 1), raw_record("decision", 2)],
            [{**raw_record("step_meta", 0), "record_type": []}],
        ):
            with self.subTest(records=records), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "bad.gz"
                with gzip.open(path, "wt", encoding="utf-8") as target:
                    for record in records:
                        target.write(json.dumps(record) + "\n")
                with self.assertRaises(ValueError):
                    list(read_transcript(path, max_uncompressed_bytes=1024 * 1024))

    def test_rejects_nonfinite_json_numbers(self):
        for number in ("NaN", "Infinity", "1e9999", "-1e9999", "1e99999999999999999999999"):
            with self.subTest(number=number), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "bad.gz"
                with gzip.open(path, "wt", encoding="utf-8") as target:
                    record = json.dumps(raw_record("step_meta", 0))
                    target.write(record[:-1] + ',"bad":' + number + "}\n")
                with self.assertRaisesRegex(ValueError, "invalid transcript JSON"):
                    list(read_transcript(path, max_uncompressed_bytes=1024 * 1024))

    def test_preserves_decimal_cost_precision_from_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            with gzip.open(path, "wt", encoding="utf-8") as target:
                meta = json.dumps(raw_record("step_meta", 0))
                target.write(meta[:-1] + ',"cost_usd":0.00000000123456789}\n')
                target.write(json.dumps(raw_record("outcome", 1)) + "\n")
            records = list(read_transcript(path, max_uncompressed_bytes=1024 * 1024))
            self.assertEqual(records[0]["cost_usd"], Decimal("0.00000000123456789"))

    def test_unreadable_gzip_does_not_include_raw_content_in_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.gz"
            path.write_bytes(b"fake-secret-not-gzip")
            with self.assertRaisesRegex(ValueError, "unreadable transcript") as raised:
                list(read_transcript(path, max_uncompressed_bytes=1024 * 1024))
            self.assertNotIn("fake-secret", str(raised.exception))
            self.assertIsNone(raised.exception.__cause__)

    def test_duplicate_keys_and_excessive_json_nesting_are_rejected(self):
        for text in ('{"seq": 0, "seq": 1}', "[" * 2000 + "]" * 2000):
            with self.subTest(text=text[:20]), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "bad.gz"
                with gzip.open(path, "wt", encoding="utf-8") as target:
                    target.write(text + "\n")
                with self.assertRaisesRegex(
                    ValueError, "invalid transcript JSON|transcript record is not an object"
                ):
                    list(read_transcript(path, max_uncompressed_bytes=1024 * 1024))

    def test_invalid_call_prefix_is_reported_without_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.gz"
            call = {
                **raw_record("llm_call", 1),
                "conversation": "fake-secret",
                "prefix_seq": 0,
                "prefix_len": 1,
                "messages": [],
            }
            with gzip.open(path, "wt", encoding="utf-8") as target:
                for record in (raw_record("step_meta", 0), call, raw_record("outcome", 2)):
                    target.write(json.dumps(record) + "\n")
            with self.assertRaisesRegex(ValueError, "invalid call prefix") as raised:
                list(read_transcript(path, max_uncompressed_bytes=1024 * 1024))
            self.assertNotIn("fake-secret", str(raised.exception))
            self.assertIsNone(raised.exception.__cause__)

    def test_decompression_is_bounded_even_for_highly_compressible_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.gz"
            with gzip.open(path, "wt", encoding="utf-8") as target:
                target.write(json.dumps({**raw_record("step_meta", 0), "value": "a" * 5000}) + "\n")
            with self.assertRaisesRegex(ValueError, "decompression limit"):
                list(read_transcript(path, max_uncompressed_bytes=100))

    def test_limit_is_inclusive_and_rejects_invalid_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            writer.finish("success")
            with gzip.open(path, "rb") as source:
                size = len(source.read())
            self.assertEqual(len(list(read_transcript(path, max_uncompressed_bytes=size))), 2)
            with self.assertRaisesRegex(ValueError, "decompression limit"):
                list(read_transcript(path, max_uncompressed_bytes=size - 1))
            for invalid in (0, -1, True, sys.maxsize):
                with self.assertRaisesRegex(ValueError, "invalid decompression limit"):
                    list(read_transcript(path, max_uncompressed_bytes=invalid))


if __name__ == "__main__":
    unittest.main()


def test_load_transcript_returns_nothing_from_a_transcript_without_an_outcome(tmp_path):
    import gzip as _gzip
    import json as _json

    import pytest as _pytest

    from seceng_common.transcript.reader import load_transcript

    path = tmp_path / "t.gz"
    meta = {
        "schema_version": "vmp.transcript.v1",
        "seq": 0,
        "ts": "2026-12-09T00:00:00+00:00",
        "record_type": "step_meta",
        "otel.trace_id": None,
    }
    with _gzip.open(path, "wt") as out:
        out.write(_json.dumps(meta) + "\n")
    with _pytest.raises(ValueError, match="no outcome"):
        load_transcript(path, max_uncompressed_bytes=1 << 20)
