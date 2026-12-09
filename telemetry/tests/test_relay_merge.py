"""Relay spool reads preserve timestamps, precision, privacy and recovery."""

import gzip
import json
import os
import time
import uuid
from datetime import datetime
from decimal import Decimal

import pytest

from seceng_common.relay.merge import SpoolReadError, claim_spools, read_spools
from seceng_common.relay.retention import SEVEN_DAYS_SECONDS, sweep_unclaimed
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber
from seceng_common.transcript.writer import TranscriptWriter


def _layout(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step_uid = str(uuid.uuid4())
    step = root / step_uid
    step.mkdir(mode=0o700)
    return root, step_uid, step


def _write(step, name, records):
    spool = RelaySpool(step / name, Scrubber(["private-token"]), max_record_bytes=4096)
    for record in records:
        assert spool.append(record)
    assert spool.close()


def _record(ts, model, cost=Decimal("0.1234567890123456789")):
    return {
        "ts": ts,
        "record_type": "llm_call",
        "payload": {
            "model": model,
            "cost_usd": cost,
            "conversation": model,
            "messages": ["private-token"],
        },
    }


def test_read_merges_by_time_and_keeps_spools_locked_until_upload(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    _write(
        step,
        "b.jsonl",
        [_record("2026-01-01T01:00:02+01:00", "second"), _record("2026-01-01T00:00:03Z", "last")],
    )
    _write(step, "a.jsonl", [_record("2026-01-01T00:00:02Z", "first")])
    now = time.time()
    for name in ("a.jsonl", "b.jsonl"):
        os.utime(step / name, (now - SEVEN_DAYS_SECONDS - 1,) * 2)
    with read_spools(
        root, step_uid, ["b.jsonl", "a.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as records:
        assert [record.payload["model"] for record in records] == ["first", "second", "last"]
        assert records[0].payload["cost_usd"] == Decimal("0.1234567890123456789")
        assert "private-token" not in repr(records)
        assert sweep_unclaimed(root, now=now).removed == 0
    assert sweep_unclaimed(root, now=now).removed == 2


def test_merge_into_transcript_preserves_original_time_and_call_summary(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    _write(step, "one.jsonl", [_record("2026-01-01T01:00:02+01:00", "model")])
    transcript = tmp_path / "transcript.gz"
    writer = TranscriptWriter(transcript, Scrubber(), {}, {})
    with read_spools(
        root, step_uid, ["one.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as records:
        for record in records:
            assert writer.emit("llm_call", record.payload, timestamp=record.timestamp) == 1
        assert writer.finish("ok")
        with gzip.open(transcript, "rt") as stream:
            lines = [json.loads(line) for line in stream]
        assert lines[1]["ts"] == "2026-01-01T00:00:02+00:00"
        assert writer.call_summaries()[0]["ts"] == lines[1]["ts"]
        assert lines[1]["seq"] == writer.call_summaries()[0]["seq"]


def test_claim_retains_spool_until_acknowledged_and_then_removes_it(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    _write(step, "one.jsonl", [_record("2026-01-01T00:00:02Z", "model")])
    with (
        pytest.raises(RuntimeError),
        claim_spools(
            root, step_uid, ["one.jsonl"], max_total_bytes=8192, max_record_bytes=4096
        ) as claim,
    ):
        assert len(claim.records) == 1
        raise RuntimeError("upload failed")
    assert (step / "one.jsonl").exists()
    with claim_spools(
        root, step_uid, ["one.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as claim:
        claim.acknowledge()
        assert not (step / "one.jsonl").exists()
        with pytest.raises(SpoolReadError):
            claim.acknowledge()
    with pytest.raises(SpoolReadError):
        claim.acknowledge()


def test_claim_refuses_replaced_file_without_deleting_other_spools(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    for name in ("a.jsonl", "b.jsonl"):
        _write(step, name, [_record("2026-01-01T00:00:02Z", "model")])
    with claim_spools(
        root, step_uid, ["a.jsonl", "b.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as claim:
        (step / "b.jsonl").rename(step / "saved")
        (step / "b.jsonl").write_text("replacement")
        with pytest.raises(SpoolReadError):
            claim.acknowledge()
        assert (step / "a.jsonl").exists()
        assert (step / "b.jsonl").read_text() == "replacement"


def test_writer_rejects_naive_timestamp_without_raising(tmp_path):
    writer = TranscriptWriter(tmp_path / "transcript.gz", Scrubber(), {}, {})
    assert writer.emit("decision", {}, timestamp=datetime(2026, 1, 1)) is None
    assert writer.counters()["records_dropped"] == 1
    assert writer.finish("ok")


def test_active_or_truncated_spool_is_retryable_and_never_removed(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    path = step / "active.jsonl"
    spool = RelaySpool(path, Scrubber(), max_record_bytes=4096)
    assert spool.append(_record("2026-01-01T00:00:02Z", "model"))
    with (
        pytest.raises(SpoolReadError),
        read_spools(root, step_uid, ["active.jsonl"], max_total_bytes=8192, max_record_bytes=4096),
    ):
        pass
    assert spool.close()
    with path.open("ab") as out:
        out.write(b'{"partial":')
    with (
        pytest.raises(SpoolReadError),
        read_spools(root, step_uid, ["active.jsonl"], max_total_bytes=8192, max_record_bytes=4096),
    ):
        pass
    assert path.exists()


@pytest.mark.parametrize(
    "contents",
    [
        b'{"ts":"2026-01-01T00:00:00","record_type":"llm_call","payload":{}}\n',
        b'{"ts":"2026-01-01T00:00:00Z","record_type":"llm_call","payload":{"seq":3}}\n',
        b'{"ts":"2026-01-01T00:00:00Z","record_type":"llm_call","payload":{"cost":NaN}}\n',
        b'{"ts":"2026-01-01T00:00:00Z","record_type":"llm_call","payload":{},"payload":{}}\n',
    ],
)
def test_invalid_records_fail_as_a_whole_without_disclosing_content(tmp_path, contents):
    root, step_uid, step = _layout(tmp_path)
    path = step / "bad.jsonl"
    path.write_bytes(contents)
    path.chmod(0o600)
    with (
        pytest.raises(SpoolReadError) as caught,
        read_spools(root, step_uid, ["bad.jsonl"], max_total_bytes=8192, max_record_bytes=4096),
    ):
        pass
    assert "payload" not in str(caught.value)
    assert path.exists()


def test_symlinks_unsafe_permissions_and_size_are_rejected(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    _write(step, "good.jsonl", [_record("2026-01-01T00:00:00Z", "model")])
    (step / "link.jsonl").symlink_to(step / "good.jsonl")
    for names, total, limit in [
        (["link.jsonl"], 8192, 4096),
        (["good.jsonl"], 1, 4096),
        (["good.jsonl"], 8192, 1),
        (["good.jsonl", "good.jsonl"], 8192, 4096),
        (["../good.jsonl"], 8192, 4096),
    ]:
        with (
            pytest.raises(SpoolReadError),
            read_spools(root, step_uid, names, max_total_bytes=total, max_record_bytes=limit),
        ):
            pass
    (step / "good.jsonl").chmod(0o644)
    with (
        pytest.raises(SpoolReadError),
        read_spools(root, step_uid, ["good.jsonl"], max_total_bytes=8192, max_record_bytes=4096),
    ):
        pass


def _call(conversation, messages, ts="2026-01-01T00:00:00Z"):
    return {
        "ts": ts,
        "record_type": "llm_call",
        "payload": {"model": "m", "conversation": conversation, "messages": messages},
    }


def _turns(count, prefix="turn", size=1000):
    return [
        {"role": "user", "content": f"{prefix} {index} " + "x" * size} for index in range(count)
    ]


def test_a_session_spool_grows_linearly_and_merges_full_histories(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    spool = RelaySpool(
        step / "box.jsonl",
        Scrubber(["private-token"]),
        max_record_bytes=1 << 20,
        prefix_histories=True,
    )
    history = _turns(40)
    for length in range(1, 41):
        assert spool.append(_call("review", history[:length]))
    assert spool.close()
    # Forty calls of a growing history, but each line holds only its new turn.
    assert (step / "box.jsonl").stat().st_size < 40 * 1500
    with read_spools(
        root, step_uid, ["box.jsonl"], max_total_bytes=1 << 20, max_record_bytes=1 << 20
    ) as records:
        assert [record.payload["messages"] for record in records] == [
            history[:length] for length in range(1, 41)
        ]
        assert all(record.payload["conversation"] == "review" for record in records)
        assert not any("prefix_seq" in record.payload for record in records)


def test_interleaved_sessions_sharing_a_conversation_name_each_deduplicate(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    spool = RelaySpool(
        step / "box.jsonl", Scrubber([]), max_record_bytes=1 << 20, prefix_histories=True
    )
    first, second = _turns(20, "first"), _turns(20, "second")
    for length in range(1, 21):
        assert spool.append(_call("review", first[:length]))
        assert spool.append(_call("review", second[:length]))
    assert spool.close()
    assert (step / "box.jsonl").stat().st_size < 40 * 1500
    with read_spools(
        root, step_uid, ["box.jsonl"], max_total_bytes=1 << 20, max_record_bytes=1 << 20
    ) as records:
        messages = [record.payload["messages"] for record in records]
    assert messages[0::2] == [first[:n] for n in range(1, 21)]
    assert messages[1::2] == [second[:n] for n in range(1, 21)]


def test_a_dropped_call_never_becomes_a_later_calls_prefix(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    spool = RelaySpool(
        step / "box.jsonl", Scrubber([]), max_record_bytes=4096, prefix_histories=True
    )
    small = _turns(2, size=10)
    oversized = [*small, {"role": "user", "content": "y" * 8000}]
    assert spool.append(_call("review", small))
    # Too large for the spool: dropped, so the next call cannot extend it.
    assert not spool.append(_call("review", oversized))
    assert spool.append(_call("review", [*small, {"role": "user", "content": "short"}]))
    assert spool.close()
    with read_spools(
        root, step_uid, ["box.jsonl"], max_total_bytes=1 << 20, max_record_bytes=4096
    ) as records:
        assert [record.payload["messages"] for record in records] == [
            small,
            [*small, {"role": "user", "content": "short"}],
        ]


def test_a_delta_whose_prefix_is_missing_makes_the_spool_unreadable(tmp_path):
    root, step_uid, step = _layout(tmp_path)
    spool = RelaySpool(
        step / "box.jsonl", Scrubber([]), max_record_bytes=1 << 20, prefix_histories=True
    )
    history = _turns(3, size=10)
    for length in range(1, 4):
        assert spool.append(_call("review", history[:length]))
    assert spool.close()
    path = step / "box.jsonl"
    lines = path.read_bytes().splitlines(keepends=True)
    assert json.loads(lines[1])["payload"]["prefix_seq"] == 0
    path.write_bytes(b"".join(lines[1:]))
    with (
        pytest.raises(SpoolReadError),
        read_spools(
            root, step_uid, ["box.jsonl"], max_total_bytes=1 << 20, max_record_bytes=1 << 20
        ),
    ):
        pass


def test_root_reads_spools_its_relay_service_user_owns(tmp_path, monkeypatch):
    """A root worker claims spools written by the relay running as its own user."""
    root, step_uid, step = _layout(tmp_path)
    _write(step, "box.jsonl", [_record("2026-01-01T00:00:00Z", "first")])
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with read_spools(
        root, step_uid, ["box.jsonl"], max_total_bytes=8192, max_record_bytes=4096
    ) as records:
        assert records[0].payload["model"] == "first"


def test_a_spool_owned_by_someone_other_than_its_root_owner_is_refused(tmp_path, monkeypatch):
    root, step_uid, step = _layout(tmp_path)
    _write(step, "box.jsonl", [_record("2026-01-01T00:00:00Z", "first")])
    real = os.fstat
    owner = os.geteuid()
    root_info = os.stat(root)

    def fstat(fd):
        info = real(fd)
        if os.path.samestat(info, root_info):
            # The root belongs to another user than the spools under it.
            return os.stat_result((*info[:4], owner + 1, *info[5:]))
        return info

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fstat", fstat)
    with (
        pytest.raises(SpoolReadError),
        read_spools(root, step_uid, ["box.jsonl"], max_total_bytes=8192, max_record_bytes=4096),
    ):
        pass


@pytest.mark.parametrize("mode", [0o740, 0o750, 0o704])
def test_a_spool_directory_others_can_read_is_refused_everywhere(tmp_path, mode):
    """Spools hold transcript content: one rule for writer, reader and sweeper."""
    root, step_uid, step = _layout(tmp_path)
    _write(step, "box.jsonl", [_record("2026-01-01T00:00:00Z", "first")])
    step.chmod(mode)
    with (
        pytest.raises(SpoolReadError),
        read_spools(root, step_uid, ["box.jsonl"], max_total_bytes=8192, max_record_bytes=4096),
    ):
        pass
    assert not RelaySpool(step / "next.jsonl", Scrubber([]), max_record_bytes=4096).append(
        _record("2026-01-01T00:00:00Z", "second")
    )
    assert sweep_unclaimed(root).errors == 1
