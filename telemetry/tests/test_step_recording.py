import threading
import time
import uuid
from contextlib import suppress
from datetime import UTC, datetime

import httpx

from seceng_common.relay.registry import CaptureLimits, RelayRegistry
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

    usage = record.finish("failure", upload, "CancelledError")
    counters = usage["transcript_counters"]
    # One unknown call in the open box, and the local call its durable prefix still holds.
    assert counters["llm_calls"] == 2
    assert counters["calls_without_cost"] == 2
    assert counters["records_dropped"] >= 1
    assert usage["transcript_error"] == "JournalIncomplete"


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


def test_an_unmergeable_journal_counts_every_accepted_record_as_dropped(monkeypatch):
    record = StepRecording(str(uuid.uuid4()), "build", meta={}, secrets=[])
    for i in range(5):
        assert record.emit("tool_result", {"tool": "read", "result": f"r{i}"})
    # A writer that never lets go of its spool: nothing of it can be read.
    monkeypatch.setattr(record._journal._sink, "close", lambda timeout: False)
    usage = record.finish("success", lambda path: str(uuid.uuid4()))
    assert usage["transcript_counters"]["records_dropped"] >= 5
    assert usage["transcript_error"] == "JournalIncomplete"


def test_sigterm_raises_system_exit_inside_the_scope_only():
    import os
    import signal

    from seceng_common.transcript.step import sigterm_raises

    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(SystemExit) as stopped, sigterm_raises():
        os.kill(os.getpid(), signal.SIGTERM)
        signal.pause()
    assert stopped.value.code == 143 and signal.getsignal(signal.SIGTERM) is before


def test_the_step_journal_stores_each_history_once_and_publishes_it_whole():
    from pathlib import Path

    step = str(uuid.uuid4())
    record = StepRecording(step, "build", meta={}, secrets=[])
    record.input({"job_id": str(uuid.uuid4()), "input": {}})
    history = []
    for index in range(30):
        history.append({"role": "user", "content": f"turn {index} " + "x" * 1000})
        record.emit(
            "llm_call",
            {"conversation": "build", "messages": list(history), "model": "m", "role": "builder"},
        )
        # Model calls arrive seconds apart; a burst beyond the queue is dropped and counted.
        deadline = time.monotonic() + 5
        while record._journal._sink.pending and time.monotonic() < deadline:
            time.sleep(0.005)
    assert record._journal is not None and record._journal.close(3)
    journal = Path(record._tmp.name) / step / "agent.jsonl"
    # Thirty calls of a growing history: about 31 KiB as deltas, about 470 KiB in full.
    assert journal.stat().st_size < 30 * 1300
    lines = []

    def upload(path):
        lines.extend(read_transcript(path, max_uncompressed_bytes=1 << 22))
        return str(uuid.uuid4())

    record.finish("success", upload)
    calls = [line for line in lines if line["record_type"] == "llm_call"]
    assert [call["messages"] for call in calls] == [history[: n + 1] for n in range(30)]


def test_a_burst_of_tool_results_and_calls_reaches_the_transcript_whole():
    """An opencode stream's tool results arrive hundreds at once; none is dropped."""
    from collections import Counter

    record = StepRecording(str(uuid.uuid4()), "backporting", meta={}, secrets=[])
    for i in range(300):
        record.emit(
            "tool_result",
            {"tool": "read_file", "arguments": {"path": f"src/f{i}.c"}, "result": "x" * 2000},
        )
        if i % 15 == 0:
            record.emit(
                "llm_call",
                {
                    "conversation": f"c{i}",
                    "messages": [{"role": "user", "content": "q"}],
                    "model": "m",
                    "cost_usd": "0.001",
                },
            )
    lines = []

    def upload(path):
        lines.extend(read_transcript(path, max_uncompressed_bytes=1 << 24))
        return str(uuid.uuid4())

    usage = record.finish("success", upload)
    kinds = Counter(line["record_type"] for line in lines)
    assert kinds["tool_result"] == 300
    # Every call reaches VMP's index: a lost one would mark it incomplete.
    assert kinds["llm_call"] == 20 and len(usage["calls"]) == 20
    assert usage["transcript_counters"]["records_dropped"] == 0
    assert "transcript_error" not in usage


def _slow_last_record(monkeypatch, seconds):
    """The reviewer's R2 probe: the step's final record takes ``seconds`` to write."""
    original = RelaySpool.append

    def slow_append(self, record, *, sync=True):
        if record.get("payload", {}).get("model") == "slow":
            time.sleep(seconds)
        return original(self, record, sync=sync)

    monkeypatch.setattr(RelaySpool, "append", slow_append)


def _r2_step():
    record = StepRecording(str(uuid.uuid4()), "backporting", secrets=[], meta={})
    for i in range(30):
        record.emit("tool_result", {"tool": "read", "result": f"r{i}"})
    for i in range(10):
        record.emit(
            "llm_call",
            {
                "conversation": f"c{i}",
                "messages": [{"role": "user", "content": "q"}],
                "model": "m",
                "cost_usd": "0.001",
            },
        )
    record.emit(
        "llm_call", {"conversation": "last", "messages": [], "model": "slow", "cost_usd": "0.001"}
    )
    return record


def test_a_slow_final_record_is_waited_for_and_published_with_the_rest(monkeypatch):
    _slow_last_record(monkeypatch, 3)
    record = _r2_step()
    lines = []

    def upload(path):
        lines.extend(read_transcript(path, max_uncompressed_bytes=1 << 22))
        return str(uuid.uuid4())

    usage = record.finish("success", upload)
    kinds = [line["record_type"] for line in lines]
    # All 41: thirty tool results and eleven calls, the slow last one included.
    assert kinds.count("tool_result") == 30 and kinds.count("llm_call") == 11
    assert usage["transcript_counters"]["records_dropped"] == 0
    assert "transcript_error" not in usage and len(usage["calls"]) == 11


def test_a_spool_that_fails_midway_publishes_its_durable_prefix_and_says_so(monkeypatch):
    import os

    from seceng_common.relay import spool as spool_module

    write = os.write
    written = []

    def failing_write(fd, data):
        # The thirty-first record is cut short on disk, and the spool fails.
        if len(written) == 30:
            write(fd, bytes(data)[: len(data) // 2])
            raise OSError("disk full")
        written.append(len(data))
        return write(fd, data)

    monkeypatch.setattr(spool_module.os, "write", failing_write)
    record = _r2_step()
    lines = []

    def upload(path):
        lines.extend(read_transcript(path, max_uncompressed_bytes=1 << 22))
        return str(uuid.uuid4())

    usage = record.finish("success", upload)
    kinds = [line["record_type"] for line in lines]
    assert kinds.count("tool_result") == 30 and kinds.count("llm_call") == 0
    # The eleven calls never merged: counted, and the index is marked incomplete.
    assert usage["transcript_counters"]["records_dropped"] == 11
    assert usage["transcript_counters"]["llm_calls"] == 11
    assert usage["transcript_error"] == "JournalIncomplete"
    assert "transcript_artifact_id" in usage


# The writer thread's death is the point: its traceback is expected.
@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_writer_that_dies_leaves_an_honest_count_and_an_error(monkeypatch):
    def broken_sync(self):
        raise RuntimeError("writer bug")

    monkeypatch.setattr(RelaySpool, "sync", broken_sync)
    record = _r2_step()
    usage = record.finish("success", lambda path: str(uuid.uuid4()))
    counters = usage["transcript_counters"]
    # Its first pass is on disk; what it never wrote is counted, not silently gone.
    assert counters["records_written"] - 2 + counters["records_dropped"] >= 41
    assert usage["transcript_error"] == "JournalIncomplete"


def test_a_sandbox_spool_the_relay_never_drained_contributes_its_durable_prefix(tmp_path):
    step = str(uuid.uuid4())
    directory = tmp_path / step
    directory.mkdir(mode=0o700)
    spool = RelaySpool(directory / "box.jsonl", Scrubber(), max_record_bytes=1 << 20)
    for i in range(3):
        assert spool.append(
            {
                "ts": datetime.now(UTC).isoformat(),
                "record_type": "llm_call",
                "payload": {"conversation": f"box-{i}", "messages": [], "model": "m"},
            }
        )
    # The relay died with this partial record on disk, and released its lock.
    with open(directory / "box.jsonl", "ab") as stream:
        stream.write(b'{"ts":"2026-12-09T00:00:00+00:00","record_type":"llm')
    spool.close()
    record = StepRecording(step, "backporting", meta={}, secrets=[], relay_root=tmp_path)
    record.relay_opened("box")
    record.relay_closed("box", None)
    lines = []

    def upload(path):
        lines.extend(read_transcript(path, max_uncompressed_bytes=1 << 22))
        return str(uuid.uuid4())

    usage = record.finish("success", upload)
    assert [line["record_type"] for line in lines].count("llm_call") == 3
    assert usage["transcript_error"] == "RelaySpoolIncomplete"
    # The relay could not say how many it saw: at least one call is unknown.
    assert usage["transcript_counters"]["llm_calls"] >= 4
    # Claimed and acknowledged with the published transcript.
    assert not (directory / "box.jsonl").exists()


def test_a_sandbox_cut_with_a_call_in_flight_publishes_its_finished_calls_and_says_so(tmp_path):
    streaming, generating = threading.Event(), threading.Event()

    def upstream(request):
        if b'"stream":true' not in request.read():
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=iter([b'{"id":"gen-1","model":"m","choices":[],"usage":{"cost":0.1}}']),
            )

        def events():
            yield b'data: {"id":"gen-9","choices":[{"index":0,"delta":{"content":"a"}}]}\n\n'
            streaming.set()
            generating.wait(30)
            yield b"data: [DONE]\n\n"

        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=events())

    registry = RelayRegistry(
        tmp_path,
        api_key="host-secret",
        max_registrations=2,
        limits=CaptureLimits(4, 8, 8192, 8192, 8192, 8192, 8192),
        drain_timeout=3,
        transport=httpx.MockTransport(upstream),
    )
    step = str(uuid.uuid4())
    record = StepRecording(step, "backporting", meta={}, secrets=[], relay_root=tmp_path)
    path = registry.register(
        step_uid=step,
        sandbox="box",
        role="backporter",
        conversation="box",
        key_name="development",
        attempt=1,
    )
    record.relay_opened("box")
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as client:
        for _ in range(3):
            assert client.post(
                "http://localhost/api/v1/chat/completions", content=b'{"model":"m","messages":[]}'
            ).is_success

    def late_call():
        with (
            suppress(httpx.HTTPError),
            httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), timeout=30) as client,
        ):
            client.post(
                "http://localhost/api/v1/chat/completions",
                content=b'{"model":"m","stream":true,"messages":[]}',
            )

    caller = threading.Thread(target=late_call)
    caller.start()
    lines = []

    def upload(path):
        lines.extend(read_transcript(path, max_uncompressed_bytes=1 << 22))
        return str(uuid.uuid4())

    try:
        assert streaming.wait(5)
        record.relay_closed("box", registry.deregister(step_uid=step, sandbox="box"))
        usage = record.finish("success", upload)
    finally:
        generating.set()
        caller.join(10)
    # The three finished calls are published; the one cut is counted, and the error says so.
    assert [line["record_type"] for line in lines].count("llm_call") == 3
    assert usage["transcript_error"] == "RelaySpoolIncomplete"
    counters = usage["transcript_counters"]
    assert (counters["llm_calls"], counters["calls_without_cost"]) == (4, 1)
    assert counters["records_dropped"] == 1
    assert not (tmp_path / step / "box.jsonl").exists()
    registry.close()
