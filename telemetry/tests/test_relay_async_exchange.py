"""Relay response observation cannot stall forwarding or hide dropped chunks."""

import json
import threading
from datetime import UTC, datetime

from seceng_common.relay import async_exchange
from seceng_common.relay.async_exchange import AsyncRelayExchange
from seceng_common.relay.exchange import RelayExchange


def _observer(sink, *, queue_size=4):
    return AsyncRelayExchange(
        b'{"model":"m","messages":[]}',
        queue_size=queue_size,
        max_chunk_bytes=1024,
        exchange_options={
            "api": "chat",
            "role": "backporter",
            "conversation": "candidate",
            "sink": sink,
            "max_request_bytes": 4096,
            "max_response_bytes": 4096,
            "max_event_bytes": 4096,
        },
    )


def test_slow_recording_does_not_block_forwarding_or_finish(monkeypatch):
    entered, release = threading.Event(), threading.Event()
    original = RelayExchange.feed

    def slow(self, chunk):
        entered.set()
        assert release.wait(3)
        original(self, chunk)

    class Sink:
        def submit(self, _data):
            return True

    monkeypatch.setattr(RelayExchange, "feed", slow)
    observer = _observer(Sink())
    assert observer.feed(b'{"id":"response","choices":[]}')
    assert entered.wait(3)
    observer.finish(status_code=200)
    assert not observer.close(0)
    release.set()
    assert observer.close(3)
    assert not observer.feed(b"after finish")


def test_queue_overflow_discards_incomplete_observation(monkeypatch):
    entered, release = threading.Event(), threading.Event()
    submitted = []

    def slow(_self, _chunk):
        entered.set()
        assert release.wait(3)

    class Sink:
        def submit(self, data):
            submitted.append(data)
            return True

    monkeypatch.setattr(RelayExchange, "feed", slow)
    observer = _observer(Sink(), queue_size=1)
    assert observer.feed(b"first")
    assert entered.wait(3)
    assert observer.feed(b"second")
    assert not observer.feed(b"third")
    observer.finish(status_code=200)
    release.set()
    assert not observer.close(3)
    assert submitted == []


def test_latency_ends_at_forwarding_completion_not_when_recording_finishes(monkeypatch):
    entered, release = threading.Event(), threading.Event()
    now = [10.0]
    submitted = []
    original = RelayExchange.feed

    def slow(self, chunk):
        entered.set()
        assert release.wait(3)
        original(self, chunk)

    class Sink:
        def submit(self, data):
            submitted.append(data)
            return True

    monkeypatch.setattr(async_exchange.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(RelayExchange, "feed", slow)
    observer = _observer(Sink())
    assert observer.feed(b'{"id":"response","choices":[]}')
    assert entered.wait(3)
    now[0] = 11.25
    observer.finish(status_code=200)
    now[0] = 30.0
    release.set()
    assert observer.close(3)
    assert json.loads(submitted[0])["payload"]["latency_seconds"] == 1.25


def test_observer_can_start_after_upstream_headers_without_losing_request_timing(monkeypatch):
    now = [10.0]
    submitted = []

    class Sink:
        def submit(self, data):
            submitted.append(data)
            return True

    monkeypatch.setattr(async_exchange.time, "monotonic", lambda: now[0])
    observer = AsyncRelayExchange(
        b'{"model":"m","messages":[]}',
        queue_size=4,
        max_chunk_bytes=1024,
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        started_monotonic=5.0,
        exchange_options={
            "api": "chat",
            "role": "backporter",
            "conversation": "candidate",
            "sink": Sink(),
            "max_request_bytes": 4096,
            "max_response_bytes": 4096,
            "max_event_bytes": 4096,
        },
    )
    assert observer.feed(b'{"id":"response","choices":[]}')
    observer.finish(status_code=200)
    assert observer.close(3)
    result = json.loads(submitted[0])
    assert result["payload"]["started_at"] == "2026-01-01T00:00:00+00:00"
    assert result["payload"]["latency_seconds"] == 5.0


def test_completion_callback_runs_once_after_a_successful_submission():
    completed = []

    class Sink:
        def submit(self, _data):
            return True

    observer = AsyncRelayExchange(
        b'{"model":"m","messages":[]}',
        queue_size=1,
        max_chunk_bytes=1024,
        exchange_options={
            "api": "chat",
            "role": "reviewer",
            "conversation": "review",
            "sink": Sink(),
            "max_request_bytes": 4096,
            "max_response_bytes": 4096,
            "max_event_bytes": 4096,
        },
        on_complete=completed.append,
    )
    assert observer.feed(b'{"id":"x","choices":[]}')
    observer.finish(status_code=200)
    assert observer.close(3)
    assert observer.close(3)
    assert completed == [True]
