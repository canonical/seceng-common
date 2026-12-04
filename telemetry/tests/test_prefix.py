"""Tests for the local transcript prefix prototype."""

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
