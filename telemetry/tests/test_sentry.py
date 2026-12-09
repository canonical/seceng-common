"""Sentry receives exception structure but never the pipeline's content."""

import json

from seceng_common.scrubber import Scrubber
from seceng_common.sentry import SentryRedactor


def test_sentry_event_drops_contents_locals_and_private_tags():
    redactor = SentryRedactor(Scrubber(["secret-value"]), allowed_frames={("worker", "run")})
    event = {
        "event_id": "1234567890abcdef1234567890abcdef",
        "level": "error",
        "environment": "staging",
        "release": "worker-v1",
        "message": "private prompt secret-value",
        "request": {"data": "private source", "headers": {"authorization": "secret-value"}},
        "breadcrumbs": {"values": [{"message": "private patch"}]},
        "contexts": {"temporal.activity.input": {"api_key": "secret-value"}},
        "tags": {
            "vmp.product": "cppa",
            "vmp.package": "private-package",
            "temporal.workflow_id": "patching-private-package",
            "vmp.step_uid": "2b931adf-363a-485c-a1d9-594ca016f00e",
        },
        "exception": {
            "values": [
                {
                    "type": "ValueError",
                    "value": "private prompt secret-value",
                    "stacktrace": {
                        "frames": [
                            {
                                "module": "worker",
                                "function": "run",
                                "lineno": 20,
                                "filename": "/private-ppa/source.py",
                                "context_line": "private source",
                                "vars": {"api_key": "secret-value"},
                            },
                            {"module": "untrusted", "function": "private"},
                        ]
                    },
                }
            ]
        },
    }
    result = redactor.before_send(event, {})
    encoded = json.dumps(result)
    assert all(value not in encoded for value in ("private", "secret-value", "api_key"))
    assert result["exception"]["values"][0] == {
        "type": "ValueError",
        "stacktrace": {"frames": [{"module": "worker", "function": "run", "lineno": 20}]},
    }
    assert result["tags"]["vmp.step_uid"] == "2b931adf-363a-485c-a1d9-594ca016f00e"


def test_invalid_events_are_dropped_and_sdk_privacy_settings_are_explicit():
    redactor = SentryRedactor(Scrubber(), allowed_frames=set())
    assert redactor.before_send({"message": "private"}, {}) is None
    assert redactor.before_send({"exception": {"values": []}}, {}) is None
    assert redactor.before_send({"exception": {"values": [{}]}, "level": []}, {}) is None
    options = redactor.sdk_options()
    assert options["include_local_variables"] is False
    assert options["max_request_body_size"] == "never"
    assert options["send_default_pii"] is False
    assert options["traces_sample_rate"] == 0.0
    assert options["profiles_sample_rate"] == 0.0
    assert options["before_send_transaction"]({"message": "private"}, {}) is None


def test_global_processor_survives_later_sentry_initialization(monkeypatch):
    import sentry_sdk
    from sentry_sdk import scope
    from sentry_sdk.transport import Transport

    events = []
    local_marker = "locals-only-fixture"
    saw_local = []

    def observe_before_redaction(event, _hint):
        frames = event["exception"]["values"][0]["stacktrace"]["frames"]
        saw_local.append(
            any(local_marker in str(f.get("vars", {}).get("local_marker", "")) for f in frames)
        )
        return event

    class Capture(Transport):
        def capture_event(self, event):
            events.append(event)

        def capture_envelope(self, envelope):
            for item in envelope.items:
                if item.type == "event":
                    events.append(item.get_event())

    redactor = SentryRedactor(Scrubber(["dummy-secret-value"]), allowed_frames=set())
    # Isolate the process-wide registrations, including our observer, to this test.
    monkeypatch.setattr(scope, "global_event_processors", [])
    scope.add_global_event_processor(observe_before_redaction)
    redactor.install_global_processor()
    with sentry_sdk.init(
        dsn="http://public@localhost/1",
        transport=Capture(),
        default_integrations=False,
        include_local_variables=True,
    ):
        sentry_sdk.set_context("temporal.activity.input", {"api_key": "dummy-secret-value"})
        sentry_sdk.add_breadcrumb(message="private prompt dummy-secret-value")
        try:
            raise ValueError("dummy-secret-value private source")
        except ValueError:
            sentry_sdk.capture_exception()
    assert saw_local == [True]
    assert len(events) == 1
    assert events[0]["exception"]["values"] == [{"type": "ValueError"}]
    encoded = json.dumps(events)
    assert local_marker not in encoded
    assert "dummy-secret-value" not in encoded
    assert "private" not in encoded
    assert "temporal.activity.input" not in encoded


def test_privacy_options_are_accepted_by_the_installed_sentry_sdk():
    import sentry_sdk
    from sentry_sdk.transport import Transport

    class Discard(Transport):
        def capture_event(self, event):
            pass

        def capture_envelope(self, envelope):
            pass

    redactor = SentryRedactor(Scrubber(), allowed_frames=set())
    with sentry_sdk.init(
        dsn="http://public@localhost/1",
        transport=Discard(),
        default_integrations=False,
        **redactor.sdk_options(),
    ):
        try:
            raise RuntimeError("private message")
        except RuntimeError:
            sentry_sdk.capture_exception()


def test_own_in_app_frames_are_kept_and_tags_fit_sentrys_limit():
    from datetime import UTC, datetime

    redactor = SentryRedactor(Scrubber(), allowed_frames=set(), in_app_packages=["fixture_worker"])
    event = {
        "timestamp": datetime(2026, 12, 9, tzinfo=UTC),
        "tags": {"vmp.stage": "s" * 150, "worker.version": "v" * 201},
        "exception": {
            "values": [
                {
                    "type": "ValueError",
                    "stacktrace": {
                        "frames": [
                            {"module": "fixture_worker.steps", "function": "run", "in_app": True},
                            {"module": "fixture_worker_other", "function": "run", "in_app": True},
                            {"module": "fixture_worker.steps", "function": "lib", "in_app": False},
                            {"module": "httpx._client", "function": "send", "in_app": True},
                        ]
                    },
                }
            ]
        },
    }
    result = redactor.before_send(event, {})
    frames = result["exception"]["values"][0]["stacktrace"]["frames"]
    assert frames == [{"module": "fixture_worker.steps", "function": "run", "in_app": True}]
    assert result["timestamp"] == "2026-12-09T00:00:00+00:00"
    assert all(len(value) <= 200 for value in result["tags"].values())
