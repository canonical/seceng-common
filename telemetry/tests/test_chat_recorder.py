"""Direct chat observations retain exact cost off the model call path."""

import threading
from datetime import UTC, datetime
from decimal import Decimal

from seceng_common.scrubber import Scrubber
from seceng_common.transcript.chat import AsyncChatRecorder
from seceng_common.transcript.reader import read_transcript
from seceng_common.transcript.writer import TranscriptWriter


def _recorder(sink, **kwargs):
    return AsyncChatRecorder(
        sink,
        role="judge",
        conversation="candidate",
        key_name="dev",
        provider="openrouter",
        queue_size=kwargs.get("queue_size", 4),
        max_observation_bytes=8192,
    )


def test_success_and_failure_are_scrubbed_and_keep_exact_cost(tmp_path):
    path = tmp_path / "transcript.gz"
    writer = TranscriptWriter(path, Scrubber(["fixture-secret"]), {}, {})
    recorder = _recorder(
        lambda record, when: writer.emit("llm_call", record, timestamp=when) is not None
    )
    when = datetime(2026, 1, 1, tzinfo=UTC)
    request = b'{"model":"m","messages":[{"role":"user","content":"fixture-secret"}]}'
    response = (
        b'{"id":"gen","model":"m","choices":[],"usage":{"prompt_tokens":2,'
        b'"completion_tokens":3,"cost":0.000000000123456789}}'
    )
    assert recorder.submit(
        {
            "request_json": request,
            "response_json": response,
            "timestamp": when,
            "attempt": 1,
            "status_code": 200,
            "latency_seconds": 1.5,
        }
    )
    assert recorder.submit(
        {
            "request_json": request,
            "response_json": b"<html>fixture-secret</html>",
            "timestamp": when,
            "attempt": 3,
            "status_code": 502,
            "error_class": "HTTPStatusError",
        }
    )
    assert recorder.submit(
        {
            "request_json": request,
            "response_json": b'{"error":{"message":"fixture-secret"}}',
            "timestamp": when,
            "attempt": 2,
            "status_code": 429,
            "error_class": "HTTPStatusError",
        }
    )
    assert recorder.close(3) and writer.finish("success")
    calls = [
        record
        for record in read_transcript(path, max_uncompressed_bytes=65536)
        if record["record_type"] == "llm_call"
    ]
    assert len(calls) == 3 and calls[0]["generation_id"] == "gen"
    assert calls[0]["cost_usd"] == Decimal("0.000000000123456789")
    assert calls[1]["cost_usd"] is None and calls[1]["error_class"] == "HTTPStatusError"
    assert calls[1]["response"]["unparsed_body"] == "<html>[redacted]</html>"
    assert calls[2]["response"]["error"]["message"] == "[redacted]"
    assert "fixture-secret" not in repr(calls)
    assert recorder.dropped == 0


def test_bounded_queue_failed_sink_and_close_never_raise():
    entered, release = threading.Event(), threading.Event()

    def slow(_record, _when):
        entered.set()
        assert release.wait(5)
        return False

    recorder = _recorder(slow, queue_size=1)
    observation = {
        "request_json": b'{"messages":[]}',
        "response_json": None,
        "timestamp": datetime.now(UTC),
    }
    assert recorder.submit(observation) and entered.wait(3)
    assert recorder.submit(observation)
    assert not recorder.submit(observation)
    assert not recorder.close(0)
    release.set()
    assert recorder.close(5)
    assert recorder.dropped == 3
    assert recorder.sink_rejections == 2
    assert not recorder.submit(observation)
    assert not recorder.close(float("nan"))


def test_malformed_body_and_invalid_timestamp_are_dropped():
    recorder = _recorder(lambda *_: True)
    assert not recorder.submit({"request_json": b"{}", "timestamp": datetime(2026, 1, 1)})
    assert recorder.submit(
        {"request_json": b'{"messages":[],"messages":[]}', "timestamp": datetime.now(UTC)}
    )
    assert recorder.close(5) and recorder.dropped == 2
    assert recorder.sink_rejections == 0


def test_chat_record_retains_only_a_valid_parent_span():
    records = []
    recorder = _recorder(lambda record, _when: records.append(record) or True)
    observation = {"request_json": b'{"messages":[]}', "timestamp": datetime.now(UTC)}
    assert recorder.submit({**observation, "parent_span_id": "1234567890abcdef"})
    assert not recorder.submit({**observation, "parent_span_id": "0000000000000000"})
    assert recorder.close(5)
    assert records[0]["parent_span_id"] == "1234567890abcdef"
    assert recorder.dropped == 1


def test_direct_provider_failures_keep_the_recorded_interval():
    rows = []
    recorder = _recorder(lambda payload, when: rows.append((payload, when)) or True)
    when = datetime.now(UTC)
    for body, failure in (
        (b'{"choices":[{"finish_reason":"error"}]}', None),
        (b"malformed response", None),
        (None, "ReadTimeout"),
    ):
        assert recorder.submit(
            {
                "request_json": b'{"model":"m","messages":[]}',
                "response_json": body,
                "timestamp": when,
                "latency_seconds": 0.125,
                "error_class": failure,
            }
        )
    assert recorder.close(5)
    assert [(row["error_class"], row["latency_seconds"], ts) for row, ts in rows] == [
        (error, 0.125, when) for error in ("ProviderError", "InvalidResponse", "ReadTimeout")
    ]
