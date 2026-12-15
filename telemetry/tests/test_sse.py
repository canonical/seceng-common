"""Tests for the local relay's observational SSE parser."""

import unittest
from decimal import Decimal

from seceng_common.relay.sse import SSEObserver


class SSEObserverTests(unittest.TestCase):
    def test_fragmented_utf8_multiline_and_usage_are_observed(self):
        observer = SSEObserver(max_event_bytes=1000, max_total_bytes=5000)
        wire = (
            ': comment\r\n\r\ndata: {"id":"generation",\r\n'
            'data: "text":"😀"}\r\n\r\n'
            'data: {"choices":[],"usage":{"cost":0.00000000123456789}}\n\n'
            "data: [DONE]\n\n"
        ).encode()
        events = []
        for byte in wire:
            events.extend(observer.feed(bytes([byte])))
        self.assertEqual(events[0], {"id": "generation", "text": "😀"})
        self.assertEqual(events[1]["usage"]["cost"], Decimal("0.00000000123456789"))
        self.assertTrue(observer.done)
        self.assertTrue(observer.finish())

    def test_observation_failure_does_not_raise(self):
        for payload in (
            b'data: {"value":NaN}\n\n',
            b'data: {"id":"first","id":"second"}\n\n',
            b"data: [1]\n\n",
            b"data: \xff\n\n",
        ):
            with self.subTest(payload=payload):
                observer = SSEObserver(max_event_bytes=100, max_total_bytes=100)
                self.assertEqual(observer.feed(payload), [])
                self.assertFalse(observer.finish())

    def test_cr_only_and_fragmented_crlf_are_event_boundaries(self):
        observer = SSEObserver(max_event_bytes=100, max_total_bytes=500)
        events = []
        for fragment in (b'data: {"id":1}\r', b'\ndata: {"id":2}\r', b"\r"):
            events.extend(observer.feed(fragment))
        # Consecutive data lines belong to one event; these fragments are not
        # valid JSON when joined, so the observer reports a recording failure.
        self.assertEqual(events, [])
        self.assertFalse(observer.finish())
        observer = SSEObserver(max_event_bytes=100, max_total_bytes=500)
        events = []
        for fragment in (b'data: {"id":1}\r', b"\n\r", b'data: {"id":2}\r\r'):
            events.extend(observer.feed(fragment))
        self.assertEqual(events, [{"id": 1}, {"id": 2}])
        self.assertTrue(observer.finish())

    def test_stream_limit_preserves_events_before_limit_for_any_chunking(self):
        first = b'data: {"id":1}\n\n'
        second = b'data: {"id":2}\n\n'
        for pieces in ((first + second,), (first, second)):
            with self.subTest(pieces=len(pieces)):
                observer = SSEObserver(max_event_bytes=100, max_total_bytes=len(first) + 3)
                events = []
                for piece in pieces:
                    events.extend(observer.feed(piece))
                self.assertEqual(events, [{"id": 1}])
                self.assertFalse(observer.finish())

    def test_limits_and_incomplete_event_fail_closed(self):
        observer = SSEObserver(max_event_bytes=10, max_total_bytes=100)
        self.assertEqual(observer.feed(b"data: too long"), [])
        self.assertFalse(observer.finish())
        observer = SSEObserver(max_event_bytes=100, max_total_bytes=5)
        self.assertEqual(observer.feed(b"data: {}\n\n"), [])
        self.assertFalse(observer.finish())
        observer = SSEObserver(max_event_bytes=100, max_total_bytes=100)
        self.assertEqual(observer.feed(b'data: {"partial":true}\n'), [])
        self.assertFalse(observer.finish())
