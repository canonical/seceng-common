import uuid
from datetime import UTC, datetime

from seceng_common.relay.result import CaptureResult
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber
from seceng_common.transcript.reader import read_transcript
from seceng_common.transcript.step import StepRecording


def test_real_step_and_sandbox_merge_once_and_keep_billed_precision(tmp_path):
    step = str(uuid.uuid4())
    directory = tmp_path / step
    directory.mkdir(mode=0o700)
    record = StepRecording(
        step, "backporting", meta={}, secrets=["fixture-private"], relay_root=tmp_path
    )
    record.input({"job_id": str(uuid.uuid4()), "input": {"material": "fixture-private"}})
    with record.span("candidate", {}) as parent:
        sandbox = RelaySpool(directory / "box.jsonl", Scrubber(), max_record_bytes=4096)
        assert sandbox.append(
            {
                "ts": datetime.now(UTC).isoformat(),
                "record_type": "llm_call",
                "payload": {
                    "conversation": "candidate",
                    "messages": ["fixture-private"],
                    "model": "m",
                    "role": "backporter",
                    "cost_usd": "0.01234567890123456789012345678901",
                    "parent_span_id": parent,
                },
            }
        )
        assert sandbox.close()
        record.relay_closed("box", CaptureResult(1, 0, 0, True, True))
        record.emit("tool_result", {"result": "fixture-private"})
    registered = str(uuid.uuid4())
    lines = []

    def upload(path):
        lines.extend(read_transcript(path, max_uncompressed_bytes=65536))
        return registered

    usage = record.finish("success", upload)
    assert usage["transcript_artifact_id"] == registered
    assert [line["record_type"] for line in lines] == [
        "step_meta",
        "span_start",
        "llm_call",
        "tool_result",
        "span_end",
        "outcome",
    ]
    assert "fixture-private" not in repr(lines)
    assert usage["calls"][0]["reported_cost_usd"] == "0.01234567890123456789012345678901"
    assert usage["calls"][0]["seq"] == lines[2]["seq"]
    assert not (directory / "box.jsonl").exists()
    assert record.finish("failure", upload) == usage and len(lines) == 6


def test_missing_spool_and_failed_registration_do_not_replace_business_failure():
    record = StepRecording(str(uuid.uuid4()), "patch_review", meta={}, secrets=[])
    record.relay_closed("box", CaptureResult(2, 0, 2, True, False))

    def offline(path):
        raise OSError("offline")

    usage = record.finish("failure", offline, "ExampleError")
    assert set(usage) == {"transcript_counters", "transcript_error"}
    assert usage["transcript_error"] == "OSError"
    assert (
        usage["transcript_counters"]["llm_calls"]
        == usage["transcript_counters"]["records_dropped"]
        == 2
    )


def test_open_sandboxes_and_unmerged_local_calls_leave_the_index_incomplete():
    record = StepRecording(str(uuid.uuid4()), "patch_review", meta={}, secrets=[])
    record.relay_opened("closed-box")
    record.relay_closed("closed-box", CaptureResult(0, 0, 0, True, True))
    record.relay_opened("still-open")
    assert record.emit("llm_call", {"conversation": "c", "messages": [], "model": "m"})
    record._journal._sink.close(5)  # the journal can no longer be merged
    record._journal._closed = False
    record._journal._sink._usable = False
    seen = {}

    def upload(path):
        seen["path"] = path
        return str(uuid.uuid4())

    counters = record.finish("failure", upload, "CancelledError")["transcript_counters"]
    # One unknown call in the open box, and the local call that never merged.
    assert counters["llm_calls"] == 2
    assert counters["calls_without_cost"] == 2
    assert counters["records_dropped"] >= 2


import logging  # noqa: E402

import pytest  # noqa: E402


@pytest.mark.parametrize(
    ("upload", "error"),
    [
        (lambda path: (_ for _ in ()).throw(OSError("offline")), "OSError"),
        (lambda path: "not-a-uuid", "ValueError"),
        (lambda path: (_ for _ in ()).throw(TypeError("bug")), "TypeError"),
    ],
)
def test_a_failed_publication_is_logged_and_keeps_its_counters(upload, error, caplog):
    record = StepRecording(str(uuid.uuid4()), "build", meta={}, secrets=[])
    record.emit("llm_call", {"conversation": "c", "messages": [], "model": "m"})
    caplog.set_level(logging.WARNING)
    usage = record.finish("success", upload)
    assert usage["transcript_error"] == error and "transcript_artifact_id" not in usage
    assert usage["transcript_counters"]["llm_calls"] == 1
    (warning,) = [r for r in caplog.records if r.name == "seceng_common.transcript.step"]
    assert warning.getMessage() == "Step transcript was not published"
    assert getattr(warning, "error.class") == error


def test_an_unavailable_recording_still_reports_counters_vmp_accepts():
    record = StepRecording("not-a-uuid", "build", meta={}, secrets=[])
    record.relay_closed("box", CaptureResult(3, 0, 0, True, True))
    usage = record.finish("failure", lambda path: str(uuid.uuid4()))
    assert usage["transcript_error"] == "OSError"
    assert set(usage["transcript_counters"]) == {
        "records_written",
        "records_dropped",
        "llm_calls",
        "tool_calls",
        "calls_without_cost",
        "strings_cut",
        "truncated",
    }
    assert usage["transcript_counters"]["llm_calls"] == 3


def test_nested_spans_parent_their_records_and_each_other():
    record = StepRecording(str(uuid.uuid4()), "backporting", meta={}, secrets=[])
    with record.span("outer", {}) as outer:
        with record.span("inner", {}, kind="TOOL") as inner:
            record.emit("llm_call", {"conversation": "c", "messages": [], "model": "m"})
            record.emit("tool_result", {"result": "r"})
        record.emit("decision", {"choice": "x"})
    with pytest.raises(ValueError, match="span kind"), record.span("bad", {}, kind="OTHER"):
        pass
    lines = []
    record.finish(
        "success",
        lambda path: (
            lines.extend(read_transcript(path, max_uncompressed_bytes=65536)) or str(uuid.uuid4())
        ),
    )
    starts = {r["span_id"]: r for r in lines if r["record_type"] == "span_start"}
    assert starts[outer]["parent_span_id"] is None and starts[outer]["kind"] == "AGENT"
    assert starts[inner]["parent_span_id"] == outer and starts[inner]["kind"] == "TOOL"
    parents = {
        r["record_type"]: r.get("parent_span_id")
        for r in lines
        if r["record_type"] in {"llm_call", "tool_result", "decision"}
    }
    assert parents == {"llm_call": inner, "tool_result": inner, "decision": outer}


def test_an_undrained_journal_counts_every_queued_record_as_dropped(monkeypatch):
    from seceng_common.relay.async_spool import AsyncRelaySpool

    record = StepRecording(str(uuid.uuid4()), "build", meta={}, secrets=[])
    sink = record._journal._sink
    monkeypatch.setattr(sink, "close", lambda timeout: False)
    monkeypatch.setattr(AsyncRelaySpool, "pending", property(lambda self: 5))
    counters = record.finish("success", lambda path: str(uuid.uuid4()))["transcript_counters"]
    assert counters["records_dropped"] >= 5


def test_sigterm_raises_system_exit_inside_the_scope_only():
    import os
    import signal

    from seceng_common.transcript.step import sigterm_raises

    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(SystemExit) as stopped, sigterm_raises():
        os.kill(os.getpid(), signal.SIGTERM)
        signal.pause()
    assert stopped.value.code == 143 and signal.getsignal(signal.SIGTERM) is before
