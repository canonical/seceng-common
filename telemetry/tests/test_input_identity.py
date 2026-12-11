"""Step input identities are stable, detached and scrub credentials first."""

import hashlib
import json

import pytest

from seceng_common.scrubber import Scrubber
from seceng_common.transcript.input_identity import scrubbed_input_identity


def test_digest_uses_canonical_scrubbed_input_and_returns_a_copy():
    original = {"z": ["fixture-secret", {"token": "another-secret"}], "a": "hello"}
    clean, digest = scrubbed_input_identity(original, scrubber=Scrubber(["fixture-secret"]))
    assert clean == {"a": "hello", "z": ["[redacted]", {"token": "[redacted]"}]}
    expected = json.dumps(clean, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    assert digest == hashlib.sha256(expected).hexdigest()
    assert digest != hashlib.sha256(json.dumps(original, sort_keys=True).encode()).hexdigest()
    clean["z"].append("changed")
    assert original["z"] == ["fixture-secret", {"token": "another-secret"}]


def test_equal_scrubbed_inputs_have_equal_digests_regardless_of_key_order_or_secret():
    first = {"b": {"token": "secret-one"}, "a": [1, True]}
    second = {"a": [1, True], "b": {"token": "secret-two"}}
    assert scrubbed_input_identity(first, scrubber=Scrubber()) == scrubbed_input_identity(
        second, scrubber=Scrubber()
    )


@pytest.mark.parametrize(
    "value",
    [
        {1: "non-string key"},
        {"nested": (1, 2)},
        {"nonfinite": float("nan")},
        {"nonfinite": float("inf")},
        {"binary": b"bytes"},
        {"object": object()},
    ],
)
def test_rejects_values_that_cannot_be_replayed_exactly(value):
    with pytest.raises(ValueError, match="invalid or unsafe"):
        scrubbed_input_identity(value, scrubber=Scrubber())


def test_rejects_collisions_between_redacted_object_keys():
    with pytest.raises(ValueError, match="invalid or unsafe"):
        scrubbed_input_identity(
            {"fixture-secret": 1, "[redacted]": 2}, scrubber=Scrubber(["fixture-secret"])
        )
