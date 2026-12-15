"""Transcript publication acknowledges spools only after durable registration."""

import uuid

from seceng_common.relay.merge import claim_spools
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber
from seceng_common.transcript.publish import publish_claim
from seceng_common.transcript.reader import read_transcript
from seceng_common.transcript.writer import TranscriptWriter


def _spool(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    uid = str(uuid.uuid4())
    step = root / uid
    step.mkdir(mode=0o700)
    spool = RelaySpool(step / "candidate.jsonl", Scrubber(), max_record_bytes=4096)
    assert spool.append(
        {
            "ts": "2026-01-01T00:00:00Z",
            "record_type": "llm_call",
            "payload": {"conversation": "c", "messages": [], "model": "m", "cost_usd": 0.1},
        }
    )
    assert spool.close()
    return root, uid, step


def test_success_publishes_completed_transcript_before_acknowledging(tmp_path):
    root, uid, step = _spool(tmp_path)
    writer = TranscriptWriter(tmp_path / "transcript.gz", Scrubber(), {}, {})
    seen = []

    def upload_and_register(path):
        assert (step / "candidate.jsonl").exists()
        seen.extend(read_transcript(path, max_uncompressed_bytes=65536))
        return True

    with claim_spools(
        root, uid, ["candidate.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as claim:
        result = publish_claim(
            claim,
            writer,
            status="success",
            error_class=None,
            upload_and_register=upload_and_register,
        )
    assert result.published and result.acknowledged and result.error is None
    assert [record["record_type"] for record in seen] == ["step_meta", "llm_call", "outcome"]
    assert len(result.calls) == 1 and not (step / "candidate.jsonl").exists()


def test_failed_upload_or_registration_retains_spool_and_never_raises(tmp_path):
    root, uid, step = _spool(tmp_path)
    writer = TranscriptWriter(tmp_path / "transcript.gz", Scrubber(), {}, {})

    def failing(_path):
        raise RuntimeError("private network response")

    with claim_spools(
        root, uid, ["candidate.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as claim:
        result = publish_claim(
            claim, writer, status="failure", error_class="TestError", upload_and_register=failing
        )
    assert not result.published and not result.acknowledged
    assert result.error == "transcript_publish_failed" and (step / "candidate.jsonl").exists()
    assert "private network response" not in repr(result)


def test_ack_failure_reports_published_and_preserves_remaining_spool(tmp_path, monkeypatch):
    root, uid, step = _spool(tmp_path)
    writer = TranscriptWriter(tmp_path / "transcript.gz", Scrubber(), {}, {})
    with claim_spools(
        root, uid, ["candidate.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as claim:

        def fail():
            raise OSError("private path")

        monkeypatch.setattr(claim, "acknowledge", fail)
        result = publish_claim(
            claim, writer, status="success", error_class=None, upload_and_register=lambda _: True
        )
    assert (
        result.published
        and not result.acknowledged
        and result.error == "spool_acknowledgment_failed"
    )
    assert (step / "candidate.jsonl").exists() and "private path" not in repr(result)


def test_closed_writer_cannot_upload_or_delete_spool(tmp_path):
    root, uid, step = _spool(tmp_path)
    writer = TranscriptWriter(tmp_path / "transcript.gz", Scrubber(), {}, {})
    assert writer.finish("success")
    calls = []
    with claim_spools(
        root, uid, ["candidate.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as claim:
        result = publish_claim(
            claim,
            writer,
            status="success",
            error_class=None,
            upload_and_register=lambda path: calls.append(path) or True,
        )
    assert not result.published and calls == [] and (step / "candidate.jsonl").exists()


def test_truncated_transcript_publishes_and_retains_call_summary(tmp_path):
    root, uid, step = _spool(tmp_path)
    writer = TranscriptWriter(tmp_path / "transcript.gz", Scrubber(), {}, {}, max_bytes=200)
    seen = []

    def upload(path):
        seen.extend(read_transcript(path, max_uncompressed_bytes=65536))
        return True

    with claim_spools(
        root, uid, ["candidate.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as claim:
        result = publish_claim(
            claim, writer, status="success", error_class=None, upload_and_register=upload
        )
    assert result.published and result.acknowledged
    assert result.counters["truncated"] and len(result.calls) == 1
    assert "truncated" in [record["record_type"] for record in seen]
    assert not (step / "candidate.jsonl").exists()
