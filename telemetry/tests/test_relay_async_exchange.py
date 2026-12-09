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


def _count_gets(owner):
    """Count the writer's queue reads or waits from now on: an idle blocking reader makes none."""
    calls = []
    waiter = owner._queue if hasattr(owner, "_queue") else owner._ready
    name = "get" if hasattr(owner, "_queue") else "wait"
    original = getattr(waiter, name)

    def counted(*args, **kwargs):
        calls.append(kwargs.get("timeout"))
        return original(*args, **kwargs)

    setattr(waiter, name, counted)
    return calls


def test_idle_recording_threads_block_instead_of_polling(tmp_path):
    import time

    from seceng_common.relay.async_spool import AsyncRelaySpool
    from seceng_common.relay.spool import RelaySpool
    from seceng_common.scrubber import Scrubber

    step = tmp_path / "step"
    step.mkdir(mode=0o700)
    spool = AsyncRelaySpool(
        RelaySpool(step / "box.jsonl", Scrubber([]), max_record_bytes=4096),
        max_record_bytes=4096,
    )
    observer = _observer(spool)
    time.sleep(0.05)
    spool_gets, observer_gets = _count_gets(spool), _count_gets(observer)
    time.sleep(0.5)
    assert spool_gets == [] and observer_gets == []
    observer.finish(status_code=200)
    assert observer.close(2) and spool.close(2)
    assert spool.pending == 0


def test_a_lost_stream_observation_releases_its_byte_budget_charge():
    held, charged = [], threading.Event()

    def hold(count):
        held.append(count)
        charged.set()
        return True

    def release(count):
        held.append(-count)

    class Sink:
        def submit(self, _data):
            return True

    observer = AsyncRelayExchange(
        b'{"model":"m","messages":[]}',
        queue_size=4,
        max_chunk_bytes=1024,
        exchange_options={
            "api": "chat",
            "role": "reviewer",
            "conversation": "candidate",
            "sink": Sink(),
            "max_request_bytes": 4096,
            "max_response_bytes": 1 << 20,
            "max_event_bytes": 4096,
            "streaming": True,
            "stream_bytes": (hold, release),
        },
    )
    assert observer.feed(b'data: {"choices":[{"index":0,"delta":{"content":"a"}}]}\n\n')
    assert charged.wait(3)
    # A chunk over the bound loses the observation; what it held is released.
    assert not observer.feed(b"x" * 2048)
    observer.finish(status_code=200)
    assert not observer.close(3)
    assert held and held[0] > 0 and sum(held) == 0
