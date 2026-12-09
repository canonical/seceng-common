"""The shared scrubber redacts credentials and personal data in bounded time."""

import json
import random
import re
import unittest

from seceng_common.scrubber import REDACTED, Scrubber, _redact_url_userinfo


class ScrubberTests(unittest.TestCase):
    def test_url_redaction_matches_previous_behavior_for_mixed_inputs(self):
        old = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s]+@")
        rng = random.Random(175)
        alphabet = "abZ09+.-:/@ #İıſK"
        examples = [
            "".join(rng.choice(alphabet) for _ in range(rng.randrange(80)))
            + rng.choice(("http://user:pw@host", "1://x@y", "\u212a://u@host", "", "://u@"))
            + "".join(rng.choice(alphabet) for _ in range(rng.randrange(40)))
            for _ in range(3000)
        ]
        for value in examples:
            expected = old.sub(lambda match: f"{match.group(1)}{REDACTED}@", value)
            self.assertEqual(_redact_url_userinfo(value), expected)

    def test_long_unbroken_input_and_credentials_complete_without_quadratic_scan(self):
        scrubber = Scrubber()
        long_text = "x" * 1_000_000
        self.assertEqual(scrubber.text(long_text), long_text)
        self.assertEqual(
            scrubber.text(long_text + " https://user:pass@example.org"),
            long_text + f" https://{REDACTED}@example.org",
        )
        self.assertEqual(
            scrubber.text(long_text + "://user:pass@example.org"),
            long_text + f"://{REDACTED}@example.org",
        )

    def test_existing_exporter_token_shapes_are_redacted(self):
        examples = (
            "sk-abcdefghijklmnop",
            "ASIAABCDEFGHIJKLMNOP",
            "eyJabcdefgh.abcdefghij.klmnopqrst",
        )
        scrubber = Scrubber()
        for example in examples:
            with self.subTest(example=example):
                self.assertNotIn(example, scrubber.text("content " + example))

    def test_password_alias_and_dsn_assignments_are_redacted(self):
        scrubber = Scrubber()
        result = scrubber.value({"passwd": "unusual-value", "message": "dsn=opaque-value"})
        self.assertNotIn("unusual-value", str(result))
        self.assertNotIn("opaque-value", str(result))

    def test_token_usage_is_accounting_not_a_credential(self):
        result = Scrubber().value({"token_usage": {"input_tokens": 12, "output_tokens": 3}})
        self.assertEqual(result, {"token_usage": {"input_tokens": 12, "output_tokens": 3}})

    def test_credential_named_fields_do_not_inherit_accounting_exceptions(self):
        result = Scrubber().value({"api_token_count": "opaque-value"})
        self.assertNotIn("opaque-value", str(result))

    def test_accounting_exceptions_do_not_expose_unexpected_strings(self):
        result = Scrubber().value({"token_count": "opaque-value", "token_usage": "other-secret"})
        self.assertEqual(result, {"token_count": REDACTED, "token_usage": REDACTED})

    def test_live_values_are_removed_recursively_and_longest_first(self):
        scrubber = Scrubber(["sample-secret", "sample-secret-longer"])
        original = {
            "nested": ["sample-secret-longer and sample-secret"],
            "sample-secret": "ordinary text",
        }
        cleaned = scrubber.value(original)
        self.assertEqual(cleaned["nested"], [f"{REDACTED} and {REDACTED}"])
        self.assertIn(REDACTED, cleaned)
        self.assertEqual(original["nested"][0], "sample-secret-longer and sample-secret")

    def test_new_secrets_can_be_registered_before_use(self):
        scrubber = Scrubber(["old-secret"])
        scrubber.add_secrets(["new-secret"])
        cleaned = scrubber.text("old-secret and new-secret")
        self.assertNotIn("old-secret", cleaned)
        self.assertNotIn("new-secret", cleaned)

    def test_literals_preserves_prose_while_removing_registered_credentials(self):
        scrubber = Scrubber(["private phrase/+?"])
        self.assertEqual(
            scrubber.literals("basic validation of token = 0; private phrase/+?"),
            f"basic validation of token = 0; {REDACTED}",
        )
        self.assertNotIn("private%20phrase", scrubber.literals("private%20phrase%2F%2B%3F"))

    def test_scrubbing_preserves_ordinary_prose_and_code(self):
        scrubber = Scrubber()
        for text in (
            "basic validation of the input",
            "the bearer of this patch",
            "int token = 0;",
            'const char *token = "(";',
        ):
            with self.subTest(text=text):
                self.assertEqual(scrubber.text(text), text)
        for credential in (
            "Authorization: Bearer abc",
            "Bearer abc",
            "token=1234",
            "Bearer opaque-value-123",
            "Bearer abcdefghijklmnop",
            '{"token":"("}',
        ):
            with self.subTest(credential=credential):
                self.assertNotEqual(scrubber.text(credential), credential)

    def test_registered_secrets_are_removed_from_url_encoded_values(self):
        scrubber = Scrubber(["a secret/+?word"])
        cleaned = scrubber.text(
            "https://example.invalid/?q=a%20secret%2F%2B%3Fword "
            "https://example.invalid/?q=a+secret%2f%2b%3fword"
        )
        self.assertNotIn("secret%2F%2B%3Fword", cleaned)
        self.assertNotIn("secret%2f%2b%3fword", cleaned)
        self.assertEqual(cleaned.count(REDACTED), 2)

    def test_url_escape_matching_keeps_literal_secret_characters_case_sensitive(self):
        scrubber = Scrubber(["secret.with?punctuation"])
        cleaned = scrubber.text(
            "secret.with%3fpunctuation SECRET.with%3fpunctuation secretXwith%3fpunctuation"
        )
        self.assertEqual(
            cleaned,
            f"{REDACTED} SECRET.with%3fpunctuation secretXwith%3fpunctuation",
        )

    def test_credential_fields_are_removed_but_token_counts_remain(self):
        cleaned = Scrubber().value(
            {
                "api_key": "short",
                "apiKey": "camel-value",
                "clientSecret": "another-value",
                "authorization": "secret",
                "input_tokens": 17,
                "max_tokens": 42,
                "token_count": 5,
            }
        )
        self.assertEqual(cleaned["api_key"], REDACTED)
        self.assertEqual(cleaned["authorization"], REDACTED)
        self.assertEqual(cleaned["apiKey"], REDACTED)
        self.assertEqual(cleaned["clientSecret"], REDACTED)
        self.assertEqual(cleaned["input_tokens"], 17)
        self.assertEqual(cleaned["max_tokens"], 42)
        self.assertEqual(cleaned["token_count"], 5)

    def test_pem_headers_urls_and_known_token_shapes_are_scrubbed(self):
        text = (
            "Authorization: Bearer opaque-value\n"
            "postgresql://user:password@db.example/database\n"
            "-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-material\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
            "sk-or-v1-example-token"
        )
        cleaned = Scrubber().text(text)
        for value in (
            "opaque-value",
            "user:password",
            "private-material",
            "sk-or-v1-example-token",
        ):
            self.assertNotIn(value, cleaned)
        self.assertIn("db.example/database", cleaned)

    def test_truncated_private_key_does_not_leak_its_contents(self):
        cleaned = Scrubber().text("failure: -----BEGIN PRIVATE KEY-----\npartial-material")
        self.assertNotIn("partial-material", cleaned)
        self.assertIn(REDACTED, cleaned)

    def test_credential_assignments_with_provider_prefix_do_not_leak(self):
        value = (
            "OPENROUTER_API_KEY=opaque-example-value and VMP_PASSWORD=example-password "
            'and SSH_PRIVATE_KEY="opaque-private-material"'
        )
        cleaned = Scrubber().text(value)
        self.assertNotIn("opaque-example-value", cleaned)
        self.assertNotIn("example-password", cleaned)
        self.assertNotIn("opaque-private-material", cleaned)

    def test_private_key_spellings_are_scrubbed_from_unstructured_text(self):
        scrubber = Scrubber()
        for value in (
            "private_key=opaque-example",
            'privateKey: "opaque-example"',
            "private-key opaque-example-123",
        ):
            with self.subTest(value=value):
                self.assertNotIn("opaque-example", scrubber.text(value))

    def test_authorization_with_an_unknown_scheme_does_not_leak(self):
        cleaned = Scrubber().text("Authorization: Custom opaque-secret\nnormal line")
        self.assertNotIn("opaque-secret", cleaned)
        self.assertIn("normal line", cleaned)

    def test_authorization_header_redacts_quoted_and_comma_separated_credentials(self):
        scrubber = Scrubber()
        examples = (
            'Authorization: Digest username="sample-user", response="sample-response"\nnext line',
            "Authorization: Custom first-credential,second-credential\nnext line",
            'Authorization: "first-credential",second-credential\nnext line',
            '{"Authorization": "Bearer quoted-credential", "model": "test"}',
        )
        for value in examples:
            with self.subTest(value=value):
                cleaned = scrubber.text(value)
                for credential in (
                    "sample-user",
                    "sample-response",
                    "first-credential",
                    "second-credential",
                    "quoted-credential",
                ):
                    self.assertNotIn(credential, cleaned)
                if "next line" in value:
                    self.assertIn("next line", cleaned)
        quoted = scrubber.text('{"Authorization": "Bearer quoted-credential", "model": "test"}')
        self.assertEqual(json.loads(quoted), {"Authorization": REDACTED, "model": "test"})

    def test_cookie_and_session_identifiers_are_scrubbed(self):
        scrubber = Scrubber()
        self.assertNotIn("cookie-value", scrubber.text("Cookie: session=cookie-value; other=x"))
        cleaned = scrubber.value({"sessionId": "session-value", "set_cookie": "cookie-value"})
        self.assertEqual(cleaned, {"sessionId": REDACTED, "set_cookie": REDACTED})

    def test_quoted_cookies_and_additional_values_do_not_leak(self):
        scrubber = Scrubber()
        raw = 'Cookie: session="first-value"; other=second-value\nnext line'
        cleaned = scrubber.text(raw)
        self.assertNotIn("first-value", cleaned)
        self.assertNotIn("second-value", cleaned)
        self.assertIn("next line", cleaned)
        quoted = scrubber.text('{"Cookie": "session=first-value", "model": "test"}')
        self.assertEqual(json.loads(quoted), {"Cookie": REDACTED, "model": "test"})

    def test_stringified_non_json_values_are_also_scrubbed(self):
        class Value:
            def __str__(self):
                return "problem with sample-secret"

        cleaned = Scrubber(["sample-secret"]).value({"error": Value(), "bytes": b"sample-secret"})
        self.assertNotIn("sample-secret", str(cleaned))

    def test_quoted_secret_with_spaces_is_entirely_removed(self):
        cleaned = Scrubber().text('{"api_key": "two secret words"}')
        self.assertNotIn("secret words", cleaned)
        self.assertIn(REDACTED, cleaned)

    def test_spaced_credentials_and_bare_token_shapes_are_removed(self):
        value = "token opaque-value-123 and github_pat_example123 and AKIA0123456789ABCDEF"
        cleaned = Scrubber().text(value)
        for secret in ("opaque-value-123", "github_pat_example123", "AKIA0123456789ABCDEF"):
            self.assertNotIn(secret, cleaned)

    def test_redacted_key_collisions_do_not_silently_drop_content(self):
        scrubber = Scrubber(["secret-one", "secret-two"])
        with self.assertRaisesRegex(ValueError, "keys collide"):
            scrubber.value({"secret-one": "first", "secret-two": "second"})


if __name__ == "__main__":
    unittest.main()


def test_scoped_secrets_are_temporary_and_follow_parent_updates():
    from seceng_common.scrubber import REDACTED, Scrubber

    parent = Scrubber(["fixture-old"])
    scoped = parent.scoped(["fixture-new"])
    parent.add_secrets(["fixture-later"])
    assert (
        scoped.text("fixture-old fixture-new fixture-later") == f"{REDACTED} {REDACTED} {REDACTED}"
    )
    assert parent.text("fixture-new") == "fixture-new"


def test_every_pattern_scrubs_hostile_input_at_the_string_cap_in_linear_time():
    # Each shape once drove a pattern quadratic (eyJ- 45 minutes at 4 MiB) or is
    # the longest unbroken input a pattern can scan from many starts.
    import time

    from seceng_common.scrubber import Scrubber

    # 1 MiB keeps CI quick; the shapes were also timed at the 4 MiB cap (about 2 s each).
    size = 1 << 20
    scrubber = Scrubber(["fixture-secret"])
    for unit in (
        "eyJ-",
        "eyJaaaa.",
        "Bearer ",
        "sk-",
        "ghp_-",
        'authorization:"\\',
        'token="\\',
        "token aaaaaaaa",
        "-----BEGIN PRIVATE KEY-----",
        "a://b@",
        "fixture-secre",
    ):
        text = (unit * (size // len(unit) + 1))[:size]
        started = time.perf_counter()
        scrubber.text(text)
        assert time.perf_counter() - started < 5, unit


def test_credential_names_in_lists_and_joined_keys_are_redacted():
    from seceng_common.scrubber import REDACTED, Scrubber

    cleaned = Scrubber().value(
        {
            "headers": [["X-Api-Key", "fixture-key"], ("Authorization", "OAuth fixture-oauth")],
            "accesstoken": "fixture-a",
            "clientsecret": "fixture-b",
            "secretkey": "fixture-c",
            "apitoken": "fixture-d",
            "auth": "fixture-e",
            "author": "kept",
            "pairs": [["model", "kept-model"], ["Accept", "kept-accept"]],
            "messages": ["about the api-token", "kept-reply"],
        }
    )
    assert "fixture" not in str(cleaned)
    assert cleaned["headers"] == [["X-Api-Key", REDACTED], ["Authorization", REDACTED]]
    assert cleaned["author"] == "kept"
    assert cleaned["pairs"] == [["model", "kept-model"], ["Accept", "kept-accept"]]
    assert cleaned["messages"] == ["about the api-token", "kept-reply"]


def test_launchpad_plaintext_signature_is_redacted():
    from seceng_common.scrubber import Scrubber

    header = (
        'OAuth realm="https://api.launchpad.net/", oauth_signature_method="PLAINTEXT", '
        'oauth_signature="&S3cr3t-fixture", oauth_signature=&S3cr3t-fixture2, '
        "?oauth_signature=%26S3cr3t-fixture3&next=kept"
    )
    cleaned = Scrubber().text(header)
    assert "S3cr3t" not in cleaned and 'oauth_signature_method="PLAINTEXT"' in cleaned
    assert cleaned.endswith("&next=kept")


def test_overlapping_and_base64_encoded_live_secrets_leave_nothing_behind():
    import base64

    from seceng_common.scrubber import REDACTED, Scrubber

    scrubber = Scrubber(["abcXYZ", "XYZdef"])
    assert scrubber.text("pre abcXYZdef post") == f"pre {REDACTED} post"
    secret = "fixture-live-secret-value"
    scrubber = Scrubber([secret])
    for prefix in (b"", b"u", b"us"):
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = encode(prefix + secret.encode() + b"!tail").decode()
            cleaned = scrubber.text(f"Basic {encoded}x")
            assert REDACTED in cleaned and encoded not in cleaned, (prefix, encode)
            assert scrubber.text(f"value={encoded}") != f"value={encoded}"


def test_number_subclasses_are_normalised_to_their_plain_type():
    import enum
    import json
    from http import HTTPStatus

    from seceng_common import json_codec
    from seceng_common.scrubber import Scrubber

    class Ratio(float):
        pass

    class Level(enum.IntEnum):
        HIGH = 3

    cleaned = Scrubber().value(
        {"status_code": HTTPStatus.OK, "ratio": Ratio(0.5), "level": Level.HIGH}
    )
    assert [type(value) for value in cleaned.values()] == [int, float, int]
    assert json.loads(json_codec.dumps(cleaned)) == {"status_code": 200, "ratio": 0.5, "level": 3}
