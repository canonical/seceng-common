"""Behavioural tests for the provisional gzip transcript writer."""

import gzip
import hashlib
import json
import os
import stat
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from seceng_common.scrubber import Scrubber
from seceng_common.transcript.prefix import PrefixDecoder
from seceng_common.transcript.writer import TranscriptWriter


def read_records(path):
    with gzip.open(path, "rt", encoding="utf-8") as source:
        return [json.loads(line) for line in source]


class WriterTests(unittest.TestCase):
    def test_outcome_groups_bills_and_tokens_without_rounding_or_inventing_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            for role, cost in (("a", "1"), ("a", "1e-40"), ("a", None), ("b", None), ("c", 0)):
                writer.emit(
                    "llm_call",
                    {
                        "conversation": role,
                        "messages": [],
                        "model": "fixture",
                        "role": role,
                        "cost_usd": cost,
                        "input_tokens": 2,
                    },
                )
            self.assertTrue(writer.finish("success"))
            with gzip.open(path, "rt") as source:
                outcome = [json.loads(line, parse_float=Decimal) for line in source][-1]
        a, b, c = outcome["usage"]
        self.assertEqual(a["reported_cost_usd"], Decimal("1." + "0" * 39 + "1"))
        self.assertEqual(
            (a["role"], a["calls"], a["calls_without_cost"], a["input_tokens"]), ("a", 3, 1, 6)
        )
        self.assertIsNone(a["output_tokens"])
        self.assertIsNone(b["reported_cost_usd"])
        self.assertEqual(c["reported_cost_usd"], 0)
        self.assertGreaterEqual(outcome["duration_seconds"], 0)

    def test_finalized_file_and_directory_are_synced_before_success(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TranscriptWriter(Path(directory) / "transcript.gz", Scrubber(), {}, {})
            real_fsync = os.fsync
            synced_modes = []

            def sync(fd):
                synced_modes.append(os.fstat(fd).st_mode)
                real_fsync(fd)

            with patch("seceng_common.transcript.writer.os.fsync", side_effect=sync):
                self.assertTrue(writer.finish("success"))
            self.assertEqual(len(synced_modes), 2)
            self.assertTrue(stat.S_ISREG(synced_modes[0]))
            self.assertTrue(stat.S_ISDIR(synced_modes[1]))

    def test_fsync_failure_makes_transcript_unpublishable(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TranscriptWriter(Path(directory) / "transcript.gz", Scrubber(), {}, {})
            with patch("seceng_common.transcript.writer.os.fsync", side_effect=OSError):
                self.assertFalse(writer.finish("success"))
            self.assertFalse(writer.finish("success"))

    def test_journal_losses_are_included_in_the_outcome_once(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            writer.account_journal_losses(dropped=3, strings_cut=2)
            with self.assertRaises(ValueError):
                writer.account_journal_losses(dropped=3, strings_cut=2)
            self.assertTrue(writer.finish("success"))
            counters = read_records(path)[-1]["counters"]
            self.assertEqual(counters["records_dropped"], 3)
            self.assertEqual(counters["strings_cut"], 2)
            self.assertEqual(writer.counters(), counters)
            with self.assertRaises(ValueError):
                writer.account_journal_losses(dropped=0, strings_cut=0)

    def test_invalid_journal_losses_do_not_change_the_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TranscriptWriter(Path(directory) / "transcript.gz", Scrubber(), {}, {})
            for dropped, strings_cut in [(-1, 0), (True, 0), (0, 1.5)]:
                with self.assertRaises(ValueError):
                    writer.account_journal_losses(dropped=dropped, strings_cut=strings_cut)
            writer.account_journal_losses(dropped=0, strings_cut=0)
            self.assertTrue(writer.finish("success"))

    def test_records_in_nested_spans_keep_context_and_explicit_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "span.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            payload = {"tool_name": "read", "result": "content"}
            with writer.span("outer", "AGENT") as outer:
                writer.emit("tool_result", payload)
                with writer.span("inner", "TOOL") as inner:
                    writer.emit("llm_call", {"conversation": "c", "messages": [], "model": "m"})
                    writer.emit("decision", {"parent_span_id": outer, "decision": "retry"})
                writer.emit("patch", {"name": "patch"})
            writer.emit("decision", {"decision": "done"})
            self.assertTrue(writer.finish("success"))
            records = read_records(path)
            by_type = {
                r["record_type"]: r
                for r in records
                if r["record_type"] not in {"span_start", "span_end", "decision"}
            }
            decisions = [r for r in records if r["record_type"] == "decision"]
            self.assertEqual(by_type["tool_result"]["parent_span_id"], outer)
            self.assertEqual(by_type["llm_call"]["parent_span_id"], inner)
            self.assertEqual(by_type["patch"]["parent_span_id"], outer)
            self.assertEqual(decisions[0]["parent_span_id"], outer)
            self.assertNotIn("parent_span_id", decisions[1])
            self.assertNotIn("parent_span_id", payload)

    def test_nested_spans_preserve_parent_and_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "span.gz"
            writer = TranscriptWriter(path, Scrubber(["secret-value"]), {}, {})
            with (
                writer.span("outer", "AGENT", {"detail": "secret-value"}) as outer,
                self.assertRaisesRegex(ValueError, "business failure"),
                writer.span("inner", "TOOL") as inner,
            ):
                raise ValueError("business failure")
            self.assertTrue(writer.finish("failure"))
            records = read_records(path)
            starts = [r for r in records if r["record_type"] == "span_start"]
            ends = [r for r in records if r["record_type"] == "span_end"]
            self.assertEqual(starts[0]["span_id"], outer)
            self.assertEqual(starts[1]["span_id"], inner)
            self.assertEqual(starts[1]["parent_span_id"], outer)
            self.assertEqual(ends[0]["status"], "error")
            self.assertEqual(ends[0]["error_class"], "ValueError")
            self.assertEqual(ends[1]["status"], "ok")
            self.assertNotIn("secret-value", json.dumps(records))

    def test_concurrent_spans_do_not_share_parents(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spans.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            barrier = threading.Barrier(2)

            def run(name):
                with writer.span(name, "AGENT") as parent:
                    barrier.wait(timeout=5)
                    with writer.span(f"{name}-child", "TOOL") as child:
                        return parent, child

            with ThreadPoolExecutor(max_workers=2) as pool:
                pairs = list(pool.map(run, ["a", "b"]))
            self.assertTrue(writer.finish("success"))
            starts = {
                r["span_id"]: r for r in read_records(path) if r["record_type"] == "span_start"
            }
            for parent, child in pairs:
                self.assertIsNone(starts[parent]["parent_span_id"])
                self.assertEqual(starts[child]["parent_span_id"], parent)

    def test_unwritable_transcript_does_not_change_the_business_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TranscriptWriter(Path(directory) / "missing" / "span.gz", Scrubber(), {}, {})
            with (
                self.assertRaisesRegex(ValueError, "business failure"),
                writer.span("step", "AGENT") as span_id,
            ):
                self.assertIsNone(span_id)
                raise ValueError("business failure")

    def test_transcript_is_private_even_with_permissive_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            previous = os.umask(0)
            try:
                writer = TranscriptWriter(path, Scrubber(), {}, {})
            finally:
                os.umask(previous)
            self.assertTrue(writer.finish("success"))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_existing_file_or_symlink_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "existing"
            target.write_bytes(b"preserve")
            link = Path(directory) / "link"
            link.symlink_to(target)
            for path in (target, link):
                with self.subTest(path=path):
                    writer = TranscriptWriter(path, Scrubber(), {}, {})
                    self.assertFalse(writer.finish("failure"))
                    self.assertEqual(target.read_bytes(), b"preserve")

    def test_redacted_prefixes_round_trip_and_outcome_is_last(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.jsonl.gz"
            writer = TranscriptWriter(path, Scrubber(["fake-secret"]), {"vmp.step_uid": "step"}, {})
            writer.emit(
                "llm_call", {"conversation": "a", "messages": ["fake-secret"], "cost_usd": 0}
            )
            writer.emit("llm_call", {"conversation": "a", "messages": ["fake-secret", "ok"]})
            self.assertTrue(writer.finish("success"))
            self.assertTrue(writer.finish("success"))
            records = read_records(path)
            self.assertEqual(
                [r["record_type"] for r in records],
                ["step_meta", "llm_call", "llm_call", "outcome"],
            )
            self.assertNotIn("fake-secret", json.dumps(records))
            self.assertTrue(all("otel.trace_id" in record for record in records))
            decoder = PrefixDecoder()
            self.assertEqual(decoder.decode(records[1]), ["[redacted]"])
            self.assertEqual(decoder.decode(records[2]), ["[redacted]", "ok"])
            self.assertEqual(records[-1]["counters"], writer.counters())
            self.assertEqual(writer.counters()["calls_without_cost"], 1)
            before = writer.counters()
            self.assertIsNone(writer.emit("decision", {"message": "after close"}))
            self.assertEqual(writer.counters(), before)

    def test_summary_contains_no_messages_and_keeps_exact_cost(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TranscriptWriter(Path(directory) / "transcript.gz", Scrubber(), {}, {})
            writer.emit(
                "llm_call",
                {
                    "conversation": "a",
                    "messages": ["private prompt"],
                    "model": "invalid model with content",
                    "role": "judge",
                    "cost_usd": "0.00000000123456789",
                },
            )
            writer.finish("success")
            summary = writer.call_summaries()[0]
            self.assertEqual(summary["reported_cost_usd"], "0.00000000123456789")
            self.assertEqual(summary["role"], "judge")
            self.assertIsNone(summary["model"])
            self.assertNotIn("private prompt", json.dumps(summary))
            self.assertIn("ts", summary)

    def test_transcript_preserves_exact_numeric_provider_usage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            writer.emit(
                "llm_call",
                {
                    "conversation": "a",
                    "messages": [],
                    "usage": {"cost": Decimal("0.00000000123456789")},
                    "cost_usd": Decimal("0.00000000123456789"),
                },
            )
            self.assertTrue(writer.finish("success"))
            with gzip.open(path, "rt", encoding="utf-8") as source:
                records = [json.loads(line, parse_float=Decimal) for line in source]
            call = records[1]
            self.assertEqual(call["usage"]["cost"], Decimal("0.00000000123456789"))
            self.assertIsInstance(call["usage"]["cost"], Decimal)
            self.assertEqual(writer.call_summaries()[0]["reported_cost_usd"], "1.23456789E-9")

    def test_summary_discards_values_outside_registration_bounds(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TranscriptWriter(Path(directory) / "transcript.gz", Scrubber(), {}, {})
            writer.emit(
                "llm_call",
                {
                    "conversation": "a",
                    "messages": [],
                    "provider": "a" * 101,
                    "input_tokens": 2**63,
                    "attempt": 2**31,
                    "cost_usd": "1e1001",
                },
            )
            self.assertTrue(writer.finish("success"))
            summary = writer.call_summaries()[0]
            for field in ("provider", "input_tokens", "attempt", "reported_cost_usd"):
                self.assertIsNone(summary[field])
            self.assertEqual(writer.counters()["calls_without_cost"], 1)

    def test_one_invalid_record_does_not_prevent_later_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            self.assertIsNone(writer.emit("llm_call", {"conversation": "a"}))
            self.assertIsNotNone(writer.emit("decision", {"message": "still works"}))
            self.assertTrue(writer.finish("failure"))
            self.assertEqual(
                [r["record_type"] for r in read_records(path)], ["step_meta", "decision", "outcome"]
            )
            self.assertEqual(writer.counters()["records_dropped"], 1)

    def test_unknown_record_type_cannot_leak_a_secret_in_the_envelope(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            writer = TranscriptWriter(path, Scrubber(["fake-secret"]), {}, {})
            self.assertIsNone(writer.emit("fake-secret", {}))
            self.assertTrue(writer.finish("success"))
            self.assertNotIn("fake-secret", json.dumps(read_records(path)))
            self.assertEqual(writer.counters()["records_dropped"], 1)

    def test_large_strings_and_transcript_cap_are_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.jsonl.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {}, max_bytes=450, max_string_bytes=32)
            writer.emit("decision", {"text": "x" * 100})
            writer.emit("tool_result", {"text": "y" * 200})
            writer.emit("tool_result", {"text": "z" * 200})
            writer.finish("failure")
            records = read_records(path)
            self.assertEqual(records[0]["record_type"], "step_meta")
            self.assertEqual(records[-1]["record_type"], "outcome")
            self.assertTrue(writer.counters()["truncated"])
            self.assertEqual(sum(r["record_type"] == "truncated" for r in records), 1)
            self.assertGreater(writer.counters()["strings_cut"], 0)
            self.assertGreater(writer.counters()["records_dropped"], 0)
            self.assertEqual(records[-1]["counters"], writer.counters())

    def test_dropped_calls_keep_content_free_usage_summaries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.gz"
            writer = TranscriptWriter(path, Scrubber(["fake-secret"]), {}, {}, max_bytes=500)
            first = writer.emit(
                "llm_call",
                {"conversation": "a", "messages": ["x" * 1000], "cost_usd": "0.00001"},
            )
            self.assertIsNone(first)
            second = writer.emit(
                "llm_call",
                {
                    "conversation": "a",
                    "messages": ["private prompt"],
                    "role": "judge",
                    "generation_id": "fake-secret",
                    "cost_usd": "0.00000000123456789",
                },
            )
            self.assertIsNone(second)
            self.assertTrue(writer.finish("success"))
            summaries = writer.call_summaries()
            self.assertEqual(len(summaries), 2)
            self.assertEqual(summaries[1]["reported_cost_usd"], "0.00000000123456789")
            self.assertIsNone(summaries[1]["generation_id"])
            self.assertNotIn("private prompt", json.dumps(summaries))
            self.assertNotIn("fake-secret", json.dumps(summaries))
            persisted = {r["seq"] for r in read_records(path) if r["record_type"] == "llm_call"}
            self.assertTrue(all(summary["seq"] not in persisted for summary in summaries))
            self.assertEqual(writer.counters()["llm_calls"], 2)

    def test_bad_output_path_and_bad_payload_do_not_raise(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TranscriptWriter(Path(directory) / "missing" / "file.gz", Scrubber(), {}, {})
            self.assertIsNone(writer.emit("decision", {"message": "anything"}))
            self.assertFalse(writer.finish("failure"))
            self.assertGreater(writer.counters()["records_dropped"], 0)
            self.assertIsNone(writer.emit("llm_call", None))  # type: ignore[arg-type]

    def test_write_failure_makes_the_transcript_unusable(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = TranscriptWriter(Path(directory) / "transcript.gz", Scrubber(), {}, {})
            original_file = writer._file

            class BrokenFile:
                def write(self, _line):
                    raise OSError("write failed")

                def close(self):
                    original_file.close()

            writer._file = BrokenFile()
            self.assertIsNone(writer.emit("decision", {"message": "lost"}))
            self.assertFalse(writer.finish("failure"))
            self.assertGreater(writer.counters()["records_dropped"], 0)

    def test_utf8_string_cap_keeps_a_hash_and_original_byte_length(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.jsonl.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {}, max_string_bytes=7)
            text = "😀😀abc"
            writer.emit("decision", {"message": text})
            writer.finish("success")
            records = read_records(path)
            self.assertEqual(records[-1]["record_type"], "outcome")
            value = records[1]["message"]
            self.assertEqual(value["text"], "😀")
            self.assertEqual(value["original_bytes"], len(text.encode("utf-8")))
            self.assertEqual(value["sha256"], hashlib.sha256(text.encode("utf-8")).hexdigest())

    def test_oversized_initial_metadata_is_not_written_as_a_partial_transcript(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.jsonl.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {"x": "y"}, max_bytes=10)
            writer.finish("failure")
            self.assertFalse(path.exists())
            self.assertGreater(writer.counters()["records_dropped"], 0)

    def test_concurrent_records_get_a_single_total_order(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.jsonl.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            barrier = threading.Barrier(12)

            def emit(index):
                barrier.wait(timeout=5)
                return writer.emit("tool_result", {"index": index})

            with ThreadPoolExecutor(max_workers=12) as pool:
                sequences = list(pool.map(emit, range(12)))
            writer.finish("success")
            records = read_records(path)
            self.assertEqual([r["seq"] for r in records], sorted(r["seq"] for r in records))
            self.assertEqual(len(set(sequences)), 12)
            self.assertEqual(writer.counters()["tool_calls"], 12)

    def test_concurrent_model_calls_remain_reconstructable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "transcript.jsonl.gz"
            writer = TranscriptWriter(path, Scrubber(), {}, {})
            barrier = threading.Barrier(12)

            def emit(index):
                barrier.wait(timeout=5)
                return writer.emit(
                    "llm_call", {"conversation": "shared", "messages": [{"index": index}]}
                )

            with ThreadPoolExecutor(max_workers=12) as pool:
                sequences = list(pool.map(emit, range(12)))
            writer.finish("success")
            calls = [r for r in read_records(path) if r["record_type"] == "llm_call"]
            decoder = PrefixDecoder()
            self.assertEqual({decoder.decode(call)[0]["index"] for call in calls}, set(range(12)))
            self.assertEqual(len(set(sequences)), 12)
            self.assertEqual(len(writer.call_summaries()), 12)


if __name__ == "__main__":
    unittest.main()


def _deep(levels):
    value = "leaf"
    for _ in range(levels):
        value = [value]
    return value


class _Unprintable:
    def __str__(self):
        raise RuntimeError("no text")


def test_a_record_that_cannot_be_serialised_is_dropped_and_the_rest_published(tmp_path):
    from seceng_common.transcript.reader import read_transcript

    path = tmp_path / "t.gz"
    writer = TranscriptWriter(path, Scrubber(), {}, {})
    assert writer.emit("tool_result", {"result": _deep(5000)}) is None
    assert writer.emit("tool_result", {"result": _Unprintable()}) is None
    assert writer.emit("decision", {"choice": "kept"}) is not None
    assert writer.finish("success")
    records = list(read_transcript(path, max_uncompressed_bytes=1 << 20))
    assert [r["record_type"] for r in records] == ["step_meta", "decision", "outcome"]
    assert records[-1]["counters"]["records_dropped"] == 2


def test_an_unreadable_cost_drops_its_record_instead_of_the_transcript(tmp_path):
    from seceng_common.transcript.reader import read_transcript

    path = tmp_path / "t.gz"
    writer = TranscriptWriter(path, Scrubber(), {}, {})
    call = {"conversation": "c", "messages": [], "model": "m", "cost_usd": Decimal("1E+400")}
    writer.emit("llm_call", call)
    assert writer.finish("success")
    records = list(read_transcript(path, max_uncompressed_bytes=1 << 20))
    assert [r["record_type"] for r in records] == ["step_meta", "outcome"]
    assert writer.call_summaries()[0]["reported_cost_usd"] is None


def test_conversations_that_redact_alike_never_share_a_prefix(tmp_path):
    from seceng_common.transcript.reader import read_transcript

    path = tmp_path / "t.gz"
    writer = TranscriptWriter(path, Scrubber(["A1", "B2"]), {}, {})
    assert writer.emit("llm_call", {"conversation": "conv-A1", "messages": ["one"]}) is not None
    assert writer.emit("llm_call", {"conversation": "conv-B2", "messages": ["one", "two"]}) is None
    assert writer.finish("success")
    calls = [
        r
        for r in read_transcript(path, max_uncompressed_bytes=1 << 20)
        if r["record_type"] == "llm_call"
    ]
    assert len(calls) == 1 and calls[0]["prefix_seq"] is None


def test_a_symlinked_parent_still_publishes_with_matching_counters(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    writer = TranscriptWriter(tmp_path / "link" / "t.gz", Scrubber(), {}, {})
    writer.emit("decision", {"choice": "x"})
    assert writer.finish("success")
    assert read_records(real / "t.gz")[-1]["counters"] == writer.counters()


def test_a_call_dropped_at_the_cap_keeps_a_seq_no_record_uses(tmp_path):
    path = tmp_path / "t.gz"
    writer = TranscriptWriter(path, Scrubber(), {}, {}, max_bytes=600)
    writer.emit("llm_call", {"conversation": "c", "messages": ["x" * 2000], "model": "m"})
    assert writer.finish("success")
    records = read_records(path)
    truncated = [r for r in records if r["record_type"] == "truncated"]
    assert len(truncated) == 1
    assert writer.call_summaries()[0]["seq"] not in {r["seq"] for r in records}


def test_cache_writes_are_totalled_but_not_sent_in_the_call_index(tmp_path):
    path = tmp_path / "t.gz"
    writer = TranscriptWriter(path, Scrubber(), {}, {})
    for tokens in (3, 4):
        writer.emit(
            "llm_call",
            {"conversation": "c", "messages": [], "model": "m", "cache_write_tokens": tokens},
        )
    assert writer.finish("success")
    assert read_records(path)[-1]["usage"][0]["cache_write_tokens"] == 7
    assert all("cache_write_tokens" not in call for call in writer.call_summaries())
