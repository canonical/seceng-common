"""A relay observer assembles streamed text, tools and precise final usage."""

import json
from decimal import Decimal

from seceng_common.json_codec import dumps
from seceng_common.relay.chat_stream import ChatStreamAssembler


def _event(body):
    return f"data: {json.dumps(body)}\n\n".encode()


def test_fragmented_parallel_tool_calls_and_usage_are_assembled():
    observer = ChatStreamAssembler(max_event_bytes=4096, max_total_bytes=16384)
    wire = b"".join(
        [
            _event(
                {
                    "id": "gen-1",
                    "choices": [{"index": 0, "delta": {"role": "assistant", "content": "hi "}}],
                }
            ),
            _event(
                {
                    "id": "gen-1",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "content": "there",
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "a",
                                        "type": "function",
                                        "function": {"name": "look", "arguments": '{"q":'},
                                    },
                                    {
                                        "index": 1,
                                        "id": "b",
                                        "type": "function",
                                        "function": {"name": "other", "arguments": "{"},
                                    },
                                ],
                            },
                        }
                    ],
                }
            ),
            _event(
                {
                    "id": "gen-1",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {"index": 0, "function": {"arguments": '"x"}'}},
                                    {"index": 1, "function": {"arguments": "}"}},
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                }
            ),
            b'data: {"choices":[],"usage":{"cost":0.00000000123456789}}\n\n',
            b"data: [DONE]\n\n",
        ]
    )
    for offset in range(0, len(wire), 7):
        observer.feed(wire[offset : offset + 7])
    response = observer.result()
    assert response["complete"] is True
    assert response["generation_id"] == "gen-1"
    assert response["usage"]["cost"] == Decimal("0.00000000123456789")
    message = response["choices"][0]["message"]
    assert message["content"] == "hi there"
    assert message["tool_calls"][0]["function"] == {"name": "look", "arguments": '{"q":"x"}'}
    assert message["tool_calls"][1]["function"] == {"name": "other", "arguments": "{}"}
    assert len(response["stream_events"]) == 4
    assert json.loads(dumps(response), parse_float=Decimal)["usage"]["cost"] == Decimal(
        "0.00000000123456789"
    )


def test_conflicting_ids_are_not_attributed_and_incomplete_stream_is_marked():
    observer = ChatStreamAssembler(max_event_bytes=100, max_total_bytes=500)
    observer.feed(_event({"id": "a", "choices": []}) + _event({"id": "b", "choices": []}))
    result = observer.result()
    assert result["generation_id"] is None
    assert result["complete"] is False
    observer = ChatStreamAssembler(
        max_event_bytes=100, max_total_bytes=500, header_generation_id="header"
    )
    observer.feed(
        _event({"id": "a", "choices": []})
        + _event({"id": "b", "choices": []})
        + b"data: [DONE]\n\n"
    )
    assert observer.result()["generation_id"] == "header"


def test_observation_failure_preserves_events_before_the_limit():
    observer = ChatStreamAssembler(max_event_bytes=100, max_total_bytes=40)
    observer.feed(_event({"id": "a", "choices": []}))
    observer.feed(b"x" * 100)
    result = observer.result()
    assert result["complete"] is False
    assert result["stream_events"] == [{"id": "a", "choices": []}]


def test_many_small_deltas_remain_complete():
    observer = ChatStreamAssembler(max_event_bytes=256, max_total_bytes=500000)
    chunk = _event({"choices": [{"index": 0, "delta": {"content": "x"}}]})
    for _ in range(2000):
        observer.feed(chunk)
    observer.feed(b"data: [DONE]\n\n")
    result = observer.result()
    assert result["complete"] is True
    assert result["choices"][0]["message"]["content"] == "x" * 2000
