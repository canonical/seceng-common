"""Relay observations preserve provider usage and fail independently of forwarding."""

import json
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from decimal import Decimal

import pytest

from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.exchange import RelayExchange
from seceng_common.relay.http import SMALL_PARSE_BYTES
from seceng_common.relay.merge import read_spools
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber


def _exchange(
    sink,
    request,
    *,
    api="chat",
    streaming=False,
    generation_id=None,
    limit=4096,
    max_request_bytes=4096,
    **options,
):
    return RelayExchange(
        request,
        api=api,
        role="backporter",
        conversation="candidate",
        sink=sink,
        max_request_bytes=max_request_bytes,
        max_response_bytes=limit,
        max_event_bytes=4096,
        generation_id=generation_id,
        streaming=streaming,
        **options,
    )


def test_streamed_chat_is_recorded_with_exact_usage_and_scrubbed(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    step_uid = str(uuid.uuid4())
    step = root / step_uid
    step.mkdir(mode=0o700)
    spool = RelaySpool(step / "candidate.jsonl", Scrubber(["fake-secret"]), max_record_bytes=8192)
    sink = AsyncRelaySpool(spool, max_record_bytes=8192)
    exchange = _exchange(
        sink,
        b'{"model":"m","messages":[{"role":"user","content":"fake-secret"}],'
        b'"api_key":"another-secret","extra":{"password":"private","temperature":0}}',
        streaming=True,
        generation_id="header-id",
    )
    wire = (
        b'data: {"id":"body-id","choices":[{"index":0,"delta":{"content":"hello"}}]}\n\n'
        b'data: {"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":2,'
        b'"cost":0.00000012345678901234567890123456789}}\n\n'
        b"data: [DONE]\n\n"
    )
    for index in range(0, len(wire), 7):
        exchange.feed(wire[index : index + 7])
    assert exchange.finish(status_code=200)
    assert not exchange.finish(status_code=200)
    assert sink.close(2)
    with read_spools(
        root, step_uid, ["candidate.jsonl"], max_total_bytes=8192, max_record_bytes=8192
    ) as records:
        assert len(records) == 1
        payload = records[0].payload
        assert payload["generation_id"] == "header-id"
        assert payload["cost_usd"] == Decimal("0.00000012345678901234567890123456789")
        assert payload["input_tokens"] == 7 and payload["output_tokens"] == 2
        assert payload["response_complete"] is True
        assert "api_key" not in payload["parameters"]
        assert payload["parameters"]["extra"] == {"temperature": 0}
        assert "fake-secret" not in repr(payload)


def test_responses_stream_retains_terminal_output_and_cost():
    class Sink:
        data = None

        def submit(self, data):
            self.data = data
            return True

    sink = Sink()
    exchange = _exchange(sink, b'{"model":"m","input":"hello"}', api="responses", streaming=True)
    exchange.feed(
        b'data: {"type":"response.completed","response":{"id":"resp-1",'
        b'"output":[{"type":"message","content":"done"}],'
        b'"usage":{"input_tokens":4,"output_tokens":3,"cost":0.0123}}}\n\n'
    )
    assert exchange.finish(status_code=200)
    assert sink.data is not None
    from seceng_common.relay.exchange import _json_object

    payload = _json_object(sink.data)["payload"]
    assert payload["generation_id"] == "resp-1"
    assert payload["messages"] == ["hello"] and payload["input_was_string"] is True
    assert payload["cost_usd"] == Decimal("0.0123")
    assert payload["response"]["output"][0]["content"] == "done"
    assert payload["response_complete"] is True


def test_failure_and_oversize_recording_do_not_raise_or_rewrite_wire():
    class Sink:
        data = None

        def submit(self, data):
            self.data = data
            return True

    sink = Sink()
    request = b'{"model":"m","messages":[]}'
    exchange = _exchange(sink, request)
    exchange.feed(b"not-json from provider")
    assert exchange.finish(status_code=503)
    assert b'"error_class":"HTTPStatusError"' in sink.data
    assert b'"response":null' in sink.data
    assert b"not-json" not in sink.data
    # Content that cannot be captured still leaves a short record of the call.
    overflow = _exchange(sink, request, limit=3)
    overflow.feed(b"too many bytes")
    assert overflow.finish(status_code=200)
    assert b'"content_recorded":false' in sink.data and b"too many" not in sink.data
    assert b'"response_bytes":14' in sink.data
    invalid = _exchange(sink, b"not a request")
    assert invalid.finish(status_code=200)
    assert b'"content_recorded":false' in sink.data and b"not a request" not in sink.data


def test_sink_failure_cannot_raise_from_finish():
    class Broken:
        def submit(self, _data):
            raise RuntimeError("private")

    exchange = _exchange(Broken(), b'{"model":"m","messages":[]}')
    exchange.feed(b'{"id":"x","choices":[]}')
    assert exchange.finish(status_code=200) is False


def test_non_streaming_response_keeps_body_id_and_billed_usage():
    class Sink:
        data = None

        def submit(self, data):
            self.data = data
            return True

    sink = Sink()
    exchange = _exchange(
        sink,
        b'{"model":"requested","messages":[]}',
        key_name="patching-dev",
        provider="openrouter",
        attempt=2,
        observed_at=datetime(2026, 1, 1, 0, 0, 1, tzinfo=UTC),
    )
    exchange.feed(
        b'{"id":"generation-1","model":"resolved","choices":[],"usage":'
        b'{"prompt_tokens":5,"completion_tokens":2,"cost":0.000000000123456789}}'
    )
    assert exchange.finish(status_code=200, finished_at=datetime(2026, 1, 1, 0, 0, 4, tzinfo=UTC))
    from seceng_common.relay.exchange import _json_object

    record = _json_object(sink.data)
    payload = record["payload"]
    assert record["ts"] == "2026-01-01T00:00:04+00:00"
    assert payload["started_at"] == "2026-01-01T00:00:01+00:00"
    assert payload["generation_id"] == "generation-1"
    assert payload["model"] == "resolved"
    assert payload["key_name"] == "patching-dev"
    assert payload["provider"] == "openrouter" and payload["attempt"] == 2
    assert payload["cost_usd"] == Decimal("0.000000000123456789")
    assert payload["response_complete"] is True


def test_interrupted_stream_is_recorded_as_an_error():
    class Sink:
        data = None

        def submit(self, data):
            self.data = data
            return True

    sink = Sink()
    exchange = _exchange(sink, b'{"model":"m","messages":[]}', streaming=True)
    exchange.feed(b'data: {"id":"generation","choices":[]}\n\n')
    assert exchange.finish(status_code=200)
    assert b'"error_class":"IncompleteStream"' in sink.data
    assert b'"response":null' in sink.data


@pytest.mark.parametrize(
    ("body", "api", "streaming", "status"),
    [
        (b'{"error":{"message":"private-detail"}}', "chat", False, "ModelResponseError"),
        (
            b'data: {"error":{"message":"private-detail"}}\n\ndata: [DONE]\n\n',
            "chat",
            True,
            "ModelResponseError",
        ),
        (
            b'{"status":"failed","error":{"message":"private-detail"}}',
            "responses",
            False,
            "ModelResponseError",
        ),
        (b"invalid private-detail", "chat", False, "InvalidResponse"),
    ],
)
def test_http_success_can_contain_a_failed_timed_provider_call(body, api, streaming, status):
    records = []

    class Sink:
        def submit(self, data):
            records.append(json.loads(data))
            return True

    request = b'{"model":"m","messages":[]}' if api == "chat" else b'{"model":"m","input":"test"}'
    exchange = _exchange(Sink(), request, api=api, streaming=streaming)
    exchange.feed(body)
    ended = datetime(2026, 1, 1, tzinfo=UTC)
    assert exchange.finish(status_code=200, latency_seconds=0.125, finished_at=ended)
    (record,) = records
    assert record["ts"] == ended.isoformat()
    assert record["payload"]["latency_seconds"] == 0.125
    assert record["payload"]["error_class"] == status
    assert record["payload"]["response"] is None


class _RecordSink:
    def __init__(self):
        self.records = []

    def submit(self, data):
        self.records.append(json.loads(data, parse_float=Decimal))
        return True


class _Slots:
    """A host's parse slots, noting whether each parse found one."""

    def __init__(self, free=True):
        self.free, self.entries = free, []

    @contextmanager
    def __call__(self):
        self.entries.append(self.free)
        yield self.free


def test_a_large_call_is_parsed_only_when_it_ends_inside_a_parse_slot_and_a_small_one_needs_none():
    # A parsed history can take forty times its bytes: none is held while the call runs.
    small = [{"role": "user", "content": "hi"}]
    large = [{"role": "user", "content": "x" * SMALL_PARSE_BYTES}]
    for messages, entries in ((small, []), (large, [True])):
        sink, slots = _RecordSink(), _Slots()
        exchange = _exchange(
            sink,
            json.dumps({"model": "m", "messages": messages}).encode(),
            parsing=slots,
            max_request_bytes=1 << 20,
        )
        assert slots.entries == [] and exchange._request == {}
        exchange.feed(b'{"id":"gen","model":"m","choices":[],"usage":{"cost":0.5}}')
        assert exchange.finish(status_code=200)
        assert slots.entries == entries
        (record,) = sink.records
        assert record["payload"]["messages"] == messages
        assert record["payload"]["cost_usd"] == Decimal("0.5")
        # The record left the slot serialised: nothing parsed is kept.
        assert exchange._request == {} and exchange._raw_request == b""


def test_a_large_call_without_a_parse_slot_is_recorded_briefly_with_a_small_responses_usage():
    request = json.dumps(
        {"model": "m", "messages": [{"role": "user", "content": "x" * SMALL_PARSE_BYTES}]}
    )
    padding = "y" * SMALL_PARSE_BYTES
    for streaming, wire, cost in (
        (False, b'{"id":"gen","model":"m","choices":[],"usage":{"cost":0.5}}', Decimal("0.5")),
        (
            True,
            b'data: {"id":"gen","choices":[],"usage":{"cost":0.5}}\n\ndata: [DONE]\n\n',
            Decimal("0.5"),
        ),
        # Only a small body is read without a slot.
        (False, json.dumps({"id": "gen", "pad": padding, "usage": {"cost": 0.5}}).encode(), None),
    ):
        sink, slots = _RecordSink(), _Slots(free=False)
        exchange = _exchange(
            sink,
            request.encode(),
            streaming=streaming,
            parsing=slots,
            limit=1 << 20,
            max_request_bytes=1 << 20,
        )
        exchange.feed(wire)
        assert exchange.finish(status_code=200)
        assert slots.entries == [False]
        (record,) = sink.records
        payload = record["payload"]
        assert payload["content_recorded"] is False and payload["messages"] == []
        assert payload["status_code"] == 200 and payload["response_complete"] is True
        assert payload["cost_usd"] == cost
        assert payload["generation_id"] == ("gen" if cost else None)


def test_a_chat_stream_keeps_its_usage_past_a_large_event_that_found_no_slot():
    # A whole tool call can arrive in one delta; the usage still follows it.
    delta = {"index": 0, "delta": {"content": "x" * SMALL_PARSE_BYTES}}
    wire = (
        b'data: {"id":"gen","choices":[{"index":0,"delta":{"role":"assistant"}}]}\n\n'
        + b"data: "
        + json.dumps({"id": "gen", "choices": [delta]}).encode()
        + b'\n\ndata: {"id":"gen","choices":[],"usage":{"prompt_tokens":3,"cost":0.5}}\n\n'
        + b"data: [DONE]\n\n"
    )
    sink, slots = _RecordSink(), _Slots(free=False)
    exchange = RelayExchange(
        b'{"model":"m","messages":[]}',
        api="chat",
        role="backporter",
        conversation="candidate",
        sink=sink,
        max_request_bytes=4096,
        max_response_bytes=1 << 20,
        max_event_bytes=1 << 20,
        streaming=True,
        parsing=slots,
    )
    exchange.feed(wire)
    assert exchange.finish(status_code=200)
    assert slots.entries == [False]
    payload = sink.records[0]["payload"]
    assert payload["content_recorded"] is False
    assert payload["cost_usd"] == Decimal("0.5") and payload["input_tokens"] == 3
    assert payload["generation_id"] == "gen"


def test_a_call_the_box_hung_up_on_keeps_its_billed_response_and_says_so():
    from seceng_common.relay.http import CLIENT_DISCONNECTED

    sink = _RecordSink()
    exchange = _exchange(sink, b'{"model":"m","messages":[]}')
    exchange.feed(b'{"id":"gen","model":"m","choices":[],"usage":{"cost":0.5}}')
    assert exchange.finish(status_code=200, error_class=CLIENT_DISCONNECTED)
    payload = sink.records[0]["payload"]
    assert payload["client_disconnected"] is True and payload["error_class"] is None
    assert payload["response"]["id"] == "gen" and payload["cost_usd"] == Decimal("0.5")
    delivered = _RecordSink()
    exchange = _exchange(delivered, b'{"model":"m","messages":[]}')
    exchange.feed(b'{"id":"gen","model":"m","choices":[]}')
    assert exchange.finish(status_code=200)
    assert delivered.records[0]["payload"]["client_disconnected"] is False


def test_a_large_stream_event_is_parsed_inside_a_slot_and_without_one_ends_the_content():
    # A Responses stream's terminal event carries the whole response, so it is a body too.
    output = [{"type": "message", "content": [{"type": "output_text", "text": "x" * 70000}]}]
    response = {"id": "resp", "model": "m", "output": output, "usage": {"cost": 0.5}}
    wire = (
        b'data: {"type":"response.created","response":{"id":"resp"}}\n\n'
        + b"data: "
        + json.dumps({"type": "response.completed", "response": response}).encode()
        + b"\n\n"
    )
    for free in (True, False):
        sink, slots = _RecordSink(), _Slots(free=free)
        exchange = RelayExchange(
            b'{"model":"m","input":"hi"}',
            api="responses",
            role="backporter",
            conversation="candidate",
            sink=sink,
            max_request_bytes=4096,
            max_response_bytes=1 << 20,
            max_event_bytes=1 << 20,
            streaming=True,
            parsing=slots,
        )
        exchange.feed(wire)
        assert exchange.finish(status_code=200)
        payload = sink.records[0]["payload"]
        # The small event needs no slot; the large one, and the record, take one each.
        assert slots.entries == ([True, True] if free else [False])
        # Only a short record says it holds no content.
        assert payload.get("content_recorded", True) is free
        if free:
            assert payload["response"]["output"] == output


class _Share:
    """A listener's share of the host byte budget, as the relay charges a stream to it."""

    def __init__(self, limit):
        self.limit, self.held, self.peak, self.refused = limit, 0, 0, 0

    def hold(self, count):
        if self.held + count > self.limit:
            self.refused += 1
            return False
        self.held += count
        self.peak = max(self.peak, self.held)
        return True

    def release(self, count):
        self.held -= count

    @property
    def bytes(self):
        return (self.hold, self.release)


_DELTA = b'data: {"id":"gen","choices":[{"index":0,"delta":{"content":"tok "}}]}\n\n'
_USAGE = b'data: {"id":"gen","model":"m","choices":[],"usage":{"cost":0.25}}\n\ndata: [DONE]\n\n'


@pytest.mark.parametrize(
    "api, delta, usage",
    [
        ("chat", _DELTA, _USAGE),
        (
            "responses",
            b'data: {"type":"response.output_text.delta","delta":"tok "}\n\n',
            b'data: {"type":"response.completed","response":{"id":"resp","model":"m",'
            b'"output":[],"usage":{"cost":0.25}}}\n\n',
        ),
    ],
)
def test_a_stream_past_the_byte_budget_keeps_its_usage_and_releases_its_charge(api, delta, usage):
    from seceng_common.relay.http import STREAM_EXPANSION

    share = _Share(64 * len(delta) * STREAM_EXPANSION)
    sink = _RecordSink()
    exchange = RelayExchange(
        b'{"model":"m","messages":[],"input":"hi"}',
        api=api,
        role="reviewer",
        conversation="candidate",
        sink=sink,
        max_request_bytes=4096,
        max_response_bytes=1 << 20,
        max_event_bytes=4096,
        streaming=True,
        stream_bytes=share.bytes,
    )
    # A piece ending mid-event at the refusal: the rest of that event is still read.
    wire = delta * 100 + usage
    for start in range(0, len(wire), 37):
        exchange.feed(wire[start : start + 37])
    assert share.refused == 1 and share.peak <= share.limit and share.held == 0
    assert exchange.finish(status_code=200)
    (record,) = sink.records
    payload = record["payload"]
    assert payload["content_recorded"] is False and payload["messages"] == []
    assert payload["cost_usd"] == Decimal("0.25") and payload["model"] == "m"
    assert payload["response_bytes"] == len(wire)


def test_a_recorded_stream_holds_its_charge_until_its_record_is_written():
    share = _Share(1 << 20)
    sink = _RecordSink()
    exchange = _exchange(
        sink, b'{"model":"m","messages":[]}', streaming=True, stream_bytes=share.bytes
    )
    exchange.feed(_DELTA * 3)
    assert share.held > 0
    exchange.feed(_USAGE)
    assert exchange.finish(status_code=200) and share.held == 0 and share.refused == 0
    payload = sink.records[0]["payload"]
    assert payload["response"]["choices"][0]["message"]["content"] == "tok tok tok "
    assert payload["cost_usd"] == Decimal("0.25")
    # A call dropped before its record releases what it held too.
    dropped = _exchange(
        _RecordSink(), b'{"model":"m","messages":[]}', streaming=True, stream_bytes=share.bytes
    )
    dropped.feed(_DELTA)
    assert share.held > 0
    dropped.discard()
    assert share.held == 0 and not dropped.finish(status_code=200)
