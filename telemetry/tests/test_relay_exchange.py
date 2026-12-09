"""Relay observations preserve provider usage and fail independently of forwarding."""

import json
import uuid
from datetime import UTC, datetime
from decimal import Decimal

import pytest

from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.exchange import RelayExchange
from seceng_common.relay.merge import read_spools
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber


def _exchange(
    sink, request, *, api="chat", streaming=False, generation_id=None, limit=4096, **options
):
    return RelayExchange(
        request,
        api=api,
        role="backporter",
        conversation="candidate",
        sink=sink,
        max_request_bytes=4096,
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
    overflow = _exchange(sink, request, limit=3)
    overflow.feed(b"too many bytes")
    assert overflow.finish(status_code=200) is False
    invalid = _exchange(sink, b"not a request")
    assert invalid.finish(status_code=200) is False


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
        self.records, self.serialised = [], []

    def submit(self, data):
        self.serialised.append(data)
        return True

    def submit_record(self, record, size=None):
        self.records.append(record)
        self.sizes = [*getattr(self, "sizes", []), size]
        return True


def test_a_record_sink_receives_the_built_record_without_a_bytes_round_trip():
    sink = _RecordSink()
    exchange = _exchange(sink, b'{"model":"m","messages":[{"role":"user","content":"hi"}]}')
    exchange.feed(b'{"id":"gen","model":"m","choices":[],"usage":{"cost":0.5}}')
    assert exchange.finish(status_code=200)
    assert sink.serialised == []
    (record,) = sink.records
    assert record["payload"]["cost_usd"] == Decimal("0.5")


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
