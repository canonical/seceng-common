"""Transcript histories are stored once, as deltas from an earlier call."""

import contextlib
import unittest

from seceng_common.scrubber import REDACTED, Scrubber
from seceng_common.transcript.prefix import PrefixDecoder, PrefixEncoder


class PrefixTests(unittest.TestCase):
    def test_rebuilds_extended_histories_and_resets_on_edits(self):
        encoder, decoder = PrefixEncoder(Scrubber(["fake-secret"])), PrefixDecoder()
        first_messages = [{"role": "user", "content": "contains fake-secret"}]
        first = encoder.encode("a", 0, first_messages, lambda _: None)
        second = encoder.encode(
            "a", 1, [*first_messages, {"role": "assistant", "content": "ok"}], lambda _: None
        )
        changed = encoder.encode("a", 2, [{"role": "user", "content": "edited"}], lambda _: None)
        self.assertEqual(first["prefix_seq"], None)
        self.assertEqual(second["prefix_seq"], 0)
        self.assertEqual(second["prefix_len"], 1)
        self.assertEqual(changed["prefix_seq"], None)
        first_messages[0]["content"] = "changed later"
        self.assertEqual(decoder.decode(first)[0]["content"], f"contains {REDACTED}")
        self.assertEqual(len(decoder.decode(second)), 2)
        self.assertEqual(decoder.decode(changed), [{"role": "user", "content": "edited"}])

    def test_an_owned_history_is_persisted_as_given_and_encodes_the_same(self):
        # The relay's spool gives its own scrubbed record up: copying it twice
        # more was most of the memory its writer took for a large history.
        history = [{"role": "user", "content": "one"}, {"role": "assistant", "content": "two"}]
        copied, owned = [], []
        PrefixEncoder(None).encode("a", 0, history[:1], copied.append)
        encoder = PrefixEncoder(None)
        encoder.encode("a", 0, history[:1], owned.append, owned=True)
        given = [*history]
        encoder.encode("a", 1, given, owned.append, owned=True)
        self.assertEqual(owned[0], copied[0])
        self.assertEqual(owned[1]["prefix_seq"], 0)
        self.assertEqual(owned[1]["messages"], history[1:])
        self.assertIs(owned[1]["messages"][0], given[1])
        self.assertIsNot(copied[0]["messages"][0], history[0])

    def test_conversations_are_independent_and_corrupt_references_fail(self):
        encoder, decoder = PrefixEncoder(Scrubber()), PrefixDecoder()
        a = encoder.encode("a", 1, ["message"], lambda _: None)
        b = encoder.encode("b", 2, ["message"], lambda _: None)
        decoder.decode(a)
        decoder.decode(b)
        invalid = {"conversation": "b", "seq": 3, "prefix_seq": 1, "prefix_len": 1, "messages": []}
        with self.assertRaisesRegex(ValueError, "missing or inconsistent prefix"):
            decoder.decode(invalid)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            decoder.decode(a)

    def test_sequence_must_be_nonnegative_and_increase(self):
        encoder = PrefixEncoder(Scrubber())
        with self.assertRaises(ValueError):
            encoder.encode("a", -1, [], lambda _: None)
        encoder.encode("a", 3, [], lambda _: None)
        with self.assertRaises(ValueError):
            encoder.encode("a", 3, [], lambda _: None)
        with self.assertRaises(ValueError):
            encoder.encode("another", 2, [], lambda _: None)

    def test_failed_write_does_not_become_a_prefix(self):
        encoder, decoder = PrefixEncoder(Scrubber()), PrefixDecoder()
        first = encoder.encode("a", 1, ["first"], lambda _: None)

        def fail(_record):
            raise OSError("write failed")

        with self.assertRaises(OSError):
            encoder.encode("a", 2, ["first", "dropped"], fail)
        third = encoder.encode("a", 3, ["first", "new"], lambda _: None)
        self.assertEqual(third["prefix_seq"], 1)
        decoder.decode(first)
        self.assertEqual(decoder.decode(third), ["first", "new"])

    def test_redacted_conversation_collisions_are_rejected(self):
        encoder = PrefixEncoder(Scrubber(["secret-one", "secret-two"]))
        encoder.encode("secret-one", 1, ["first"], lambda _: None)
        with self.assertRaisesRegex(ValueError, "collide"):
            encoder.encode("secret-two", 2, ["second"], lambda _: None)

    def test_reader_can_follow_a_non_immediate_prior_prefix(self):
        decoder = PrefixDecoder()
        decoder.decode(
            {
                "conversation": "a",
                "seq": 0,
                "prefix_seq": None,
                "prefix_len": 0,
                "messages": ["first"],
            }
        )
        decoder.decode(
            {
                "conversation": "a",
                "seq": 1,
                "prefix_seq": None,
                "prefix_len": 0,
                "messages": ["changed"],
            }
        )
        result = decoder.decode(
            {"conversation": "a", "seq": 2, "prefix_seq": 0, "prefix_len": 1, "messages": ["later"]}
        )
        self.assertEqual(result, ["first", "later"])


if __name__ == "__main__":
    unittest.main()


def _turn(session, index):
    return {"role": "user", "content": f"{session} {index}"}


def test_interleaved_sessions_extend_their_own_history_among_recent_calls():
    encoder, decoder = PrefixEncoder(None, candidates=4), PrefixDecoder()
    histories = {"a": [], "b": []}
    seq = 0
    for index in range(5):
        for session in ("a", "b"):
            histories[session].append(_turn(session, index))
            record = encoder.encode("box", seq, list(histories[session]), lambda _: None)
            if index:
                assert record["prefix_seq"] == seq - 2 and len(record["messages"]) == 1
            assert decoder.decode(record) == histories[session]
            seq += 1


def test_one_candidate_keeps_the_single_previous_history_behaviour():
    encoder = PrefixEncoder(None)
    a0 = encoder.encode("box", 0, [_turn("a", 0)], lambda _: None)
    b0 = encoder.encode("box", 1, [_turn("b", 0)], lambda _: None)
    a1 = encoder.encode("box", 2, [_turn("a", 0), _turn("a", 1)], lambda _: None)
    assert a0["prefix_seq"] is None and b0["prefix_seq"] is None
    # Only "b" is remembered, so "a" cannot extend its own history.
    assert a1["prefix_seq"] is None and len(a1["messages"]) == 2


def test_a_call_that_fails_to_persist_never_becomes_a_prefix():
    encoder, decoder = PrefixEncoder(None, candidates=2), PrefixDecoder()
    first = encoder.encode("box", 0, [_turn("a", 0)], lambda _: None)

    def refuse(_record):
        raise ValueError("spool refused the record")

    with contextlib.suppress(ValueError):
        encoder.encode("box", 1, [_turn("a", 0), _turn("a", 1)], refuse)
    third = encoder.encode("box", 2, [_turn("a", 0), _turn("a", 1), _turn("a", 2)], lambda _: None)
    assert third["prefix_seq"] == 0 and third["prefix_len"] == 1
    decoder.decode(first)
    assert decoder.decode(third) == [_turn("a", 0), _turn("a", 1), _turn("a", 2)]


def test_the_encoder_keeps_digests_not_histories():
    encoder = PrefixEncoder(None, candidates=8)
    big = [{"role": "user", "content": "x" * 100_000}]
    encoder.encode("box", 0, big, lambda _: None)
    remembered = encoder._previous["box"]
    assert all(len(repr(entry)) < 200 for entry in remembered)
