"""Responses events retain the complete terminal output and precise billed usage."""

import json
from decimal import Decimal

from seceng_common.relay.responses_stream import ResponsesStreamAssembler


def event(value):
    return f"event: {value['type']}\ndata: {json.dumps(value)}\n\n".encode()


def test_fragmented_stream_uses_terminal_response_with_tools_and_precise_cost():
    assembler = ResponsesStreamAssembler(max_event_bytes=4096, max_total_bytes=16384)
    wire = b"".join(
        [
            event({"type": "response.created", "response": {"id": "gen-1"}}),
            event({"type": "response.output_text.delta", "delta": "hello"}),
            b'event: response.completed\ndata: {"type":"response.completed","response":'
            b'{"id":"gen-1","output":[{"type":"function_call","name":"lookup",'
            b'"arguments":"{}"}],"usage":{"cost":0.00000000123456789}}}\n\n',
        ]
    )
    for offset in range(0, len(wire), 3):
        assembler.feed(wire[offset : offset + 3])
    result = assembler.result()
    assert result["complete"] is True
    assert result["generation_id"] == "gen-1"
    assert result["usage"]["cost"] == Decimal("0.00000000123456789")
    assert result["response"]["output"][0]["name"] == "lookup"
    assert len(result["stream_events"]) == 3


def test_interrupted_and_failed_streams_are_distinct():
    interrupted = ResponsesStreamAssembler(max_event_bytes=1000, max_total_bytes=2000)
    interrupted.feed(event({"type": "response.output_text.delta", "delta": "partial"}))
    assert interrupted.result()["response"] is None
    assert interrupted.result()["complete"] is False
    failed = ResponsesStreamAssembler(max_event_bytes=1000, max_total_bytes=2000)
    failed.feed(
        event({"type": "response.failed", "response": {"id": "gen", "error": {"code": "oops"}}})
    )
    assert failed.result()["complete"] is True
    assert failed.result()["terminal_event"] == "response.failed"


def test_conflicts_and_overflow_do_not_claim_complete():
    assembler = ResponsesStreamAssembler(
        max_event_bytes=1000, max_total_bytes=2000, header_generation_id="header"
    )
    assembler.feed(event({"type": "response.created", "response": {"id": "one"}}))
    assembler.feed(event({"type": "response.completed", "response": {"id": "two"}}))
    assert assembler.result()["generation_id"] == "header"
    assert assembler.result()["complete"] is False
    limited = ResponsesStreamAssembler(max_event_bytes=1000, max_total_bytes=50)
    limited.feed(event({"type": "response.output_text.delta", "delta": "x" * 100}))
    assert limited.result()["complete"] is False


def test_events_after_terminal_are_invalid_but_done_marker_is_allowed():
    assembler = ResponsesStreamAssembler(max_event_bytes=1000, max_total_bytes=2000)
    assembler.feed(
        event({"type": "response.completed", "response": {"id": "one"}}) + b"data: [DONE]\n\n"
    )
    assert assembler.result()["complete"] is True
    other = ResponsesStreamAssembler(max_event_bytes=1000, max_total_bytes=2000)
    other.feed(event({"type": "response.completed", "response": {"id": "one"}}))
    other.feed(event({"type": "response.output_text.delta", "delta": "late"}))
    assert other.result()["complete"] is False
