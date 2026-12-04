"""Step events and relay calls merge under locks without exposing secrets."""

import gzip
import hashlib
import json
import uuid
from datetime import UTC, datetime
from decimal import Decimal

from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.merge import JOURNAL_RECORD_TYPES, claim_spools
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber
from seceng_common.transcript.journal import StepJournal
from seceng_common.transcript.writer import TranscriptWriter


def test_scrubbed_journal_merges_with_relay_calls_before_sequence_and_ack(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step_uid = str(uuid.uuid4())
    step = root / step_uid
    step.mkdir(mode=0o700)
    scrubber = Scrubber(["fixture-secret"])
    direct = RelaySpool(step / "agent.jsonl", scrubber, max_record_bytes=8192)
    journal = StepJournal(
        AsyncRelaySpool(direct, queue_size=8, max_record_bytes=8192), scrubber, max_string_bytes=16
    )
    assert journal.emit(
        "tool_result",
        {"content": "fixture-secret abcdefghijklmnopqrstuvwxyz"},
        timestamp=datetime(2026, 1, 1, 0, 0, 2, tzinfo=UTC),
    )
    assert journal.close(3)
    assert journal.counters()["strings_cut"] == 1
    relay = RelaySpool(step / "sandbox.jsonl", scrubber, max_record_bytes=8192)
    assert relay.append(
        {
            "ts": "2026-01-01T00:00:01+00:00",
            "record_type": "llm_call",
            "payload": {
                "model": "m",
                "conversation": "c",
                "messages": ["fixture-secret"],
                "cost_usd": Decimal("0.000000000123456789"),
            },
        }
    )
    assert relay.close()
    writer = TranscriptWriter(tmp_path / "transcript.gz", scrubber, {"vmp.step_uid": step_uid}, {})
    with claim_spools(
        root,
        step_uid,
        ["agent.jsonl", "sandbox.jsonl"],
        max_total_bytes=16384,
        max_record_bytes=8192,
        record_types=JOURNAL_RECORD_TYPES,
    ) as claim:
        assert [record.record_type for record in claim.records] == ["llm_call", "tool_result"]
        cut = claim.records[1].payload["content"]
        cleaned = "[redacted] abcdefghijklmnopqrstuvwxyz"
        assert cut["sha256"] == hashlib.sha256(cleaned.encode()).hexdigest()
        assert "fixture-secret" not in repr(claim.records)
        for record in claim.records:
            assert (
                writer.emit(record.record_type, record.payload, timestamp=record.timestamp)
                is not None
            )
        assert writer.finish("ok")
        with gzip.open(tmp_path / "transcript.gz", "rt") as source:
            records = [json.loads(line) for line in source]
        assert [record["record_type"] for record in records] == [
            "step_meta",
            "llm_call",
            "tool_result",
            "outcome",
        ]
        assert [record["seq"] for record in records] == [0, 1, 2, 3]
        assert writer.call_summaries()[0]["reported_cost_usd"] == "1.23456789E-10"
        # Simulate successful upload and registration before acknowledging files.
        assert (step / "agent.jsonl").exists() and (step / "sandbox.jsonl").exists()
        claim.acknowledge()
    assert not (step / "agent.jsonl").exists() and not (step / "sandbox.jsonl").exists()


def test_journal_counts_invalid_and_oversized_records_without_raising(tmp_path):
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    scrubber = Scrubber()
    sink = AsyncRelaySpool(
        RelaySpool(directory / "step.jsonl", scrubber, max_record_bytes=256),
        queue_size=4,
        max_record_bytes=256,
    )
    journal = StepJournal(sink, scrubber, max_string_bytes=512)
    assert not journal.emit("unsupported", {})
    assert not journal.emit("decision", {"seq": 1})
    assert not journal.emit("tool_result", {"body": "x" * 400})
    assert journal.close(3)
    assert not journal.emit("tool_result", {})
    assert journal.counters()["dropped"] == 4
