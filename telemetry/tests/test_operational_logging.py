"""Operational exports must not contain messages or private identifiers."""

import io
import json
import logging
import sys
import time

import pytest

from seceng_common.operational_logging import (
    OperationalFormatter,
    RateLimitedHandler,
    install_operational_logging,
)
from seceng_common.schema import operational_attributes
from seceng_common.scrubber import Scrubber


def test_cppas_mask_case_and_temporal_workflow_ids_as_well_as_package():
    fields = {
        "vmp.product": "cppa",
        "vmp.package": "private-package",
        "vmp.vulnerability_key": "private-vulnerability",
        "vmp.release_target": "private-ppa",
        "vmp.case_id": "private-package-private-vulnerability",
        "temporal.workflow_id": "patching-private-package-private-ppa",
        "vmp.step_uid": "2b931adf-363a-485c-a1d9-594ca016f00e",
        "prompt": "private prompt",
    }
    result, dropped = operational_attributes(fields, Scrubber())
    assert result == {
        "vmp.schema_version": "1",
        "vmp.product": "cppa",
        "vmp.step_uid": "2b931adf-363a-485c-a1d9-594ca016f00e",
    }
    assert dropped == 6
    assert "private" not in json.dumps(result)


def test_unknown_product_is_private_and_values_are_scrubbed_before_truncation():
    fields = {"vmp.package": "secret-package", "worker.name": "abc-secret-value-xyz"}
    result, dropped = operational_attributes(fields, Scrubber(["secret-value"]), limit=7)
    assert result == {"vmp.schema_version": "1", "worker.name": "abc-[re"}
    assert dropped == 1


def test_untrusted_product_and_transcript_paths_are_not_operational_identifiers():
    fields = {
        "vmp.product": "private-customer",
        "vmp.package": "private-package",
        "llm.transcript": "intake/private-customer/transcript.jsonl.gz",
    }
    result, dropped = operational_attributes(fields, Scrubber())
    assert result == {"vmp.schema_version": "1"}
    assert dropped == 3


def test_formatter_drops_unrecognised_content_and_exception_text():
    formatter = OperationalFormatter(Scrubber(["secret-value"]), {"step finished"}, {"worker"})
    try:
        raise ValueError("secret-value private prompt")
    except ValueError:
        record = logging.LogRecord(
            "worker", logging.ERROR, "", 0, "step finished", (), sys.exc_info()
        )
    record.__dict__.update(
        {"prompt": "private prompt", "vmp.product": "cppa", "vmp.package": "customer"}
    )
    output = json.loads(formatter.format(record))
    assert output["message"] == "step finished"
    assert output["error.class"] == "ValueError"
    assert "prompt" not in output and "vmp.package" not in output
    assert "secret-value" not in json.dumps(output)
    assert formatter.dropped_fields == 2


def test_formatter_replaces_dynamic_messages_and_unknown_logger_names():
    formatter = OperationalFormatter(Scrubber(), {"step finished"}, {"worker"})
    record = logging.LogRecord("private-logger", logging.INFO, "", 0, "private prompt", (), None)
    output = json.loads(formatter.format(record))
    assert output["message"] == "unclassified log message"
    assert output["logger"] == "unknown"
    record = logging.LogRecord("worker", logging.INFO, "", 0, "step finished", ("private",), None)
    assert json.loads(formatter.format(record))["message"] == "unclassified log message"
    assert formatter.dropped_fields == 0
    assert formatter.dropped_messages == 2


def test_invalid_large_numbers_and_unicode_cannot_break_formatting():
    formatter = OperationalFormatter(Scrubber(), {"safe"}, {"worker"})
    record = logging.LogRecord("worker", logging.INFO, "", 0, "safe", (), None)
    record.__dict__.update({"count": 2**10000, "worker.name": "bad\ud800unicode"})
    output = json.loads(formatter.format(record))
    # Neither fits its key's grammar, so both are dropped and counted.
    assert "count" not in output and "worker.name" not in output
    assert formatter.dropped_fields == 2


def test_fixed_log_uses_only_valid_active_span_ids():
    from opentelemetry.sdk.trace import TracerProvider

    provider = TracerProvider(shutdown_on_exit=False)
    record = logging.LogRecord("worker", logging.INFO, "", 0, "safe", (), None)
    record.__dict__.update({"otel.trace_id": "private-data", "span_id": "0" * 16})
    formatter = OperationalFormatter(Scrubber(), {"safe"}, {"worker"})
    try:
        with provider.get_tracer("fixture").start_as_current_span("step") as span:
            row = json.loads(formatter.format(record))
            assert row["otel.trace_id"] == f"{span.get_span_context().trace_id:032x}"
            assert row["span_id"] == f"{span.get_span_context().span_id:016x}"
        outside = json.loads(formatter.format(record))
        assert "otel.trace_id" not in outside and "span_id" not in outside
        assert formatter.dropped_fields == 2
    finally:
        provider.shutdown()


def test_rate_limit_summarizes_idle_logger_and_keeps_unknown_names_bounded():
    stream = io.StringIO()
    formatter = OperationalFormatter(Scrubber(), {"safe"}, {"worker"})
    handler = RateLimitedHandler(stream, formatter, {"worker"}, lines_per_second=1)
    try:
        for name in ("worker", "worker", "worker", "private-1", "private-2"):
            handler.handle(logging.LogRecord(name, logging.INFO, "", 0, "safe", (), None))
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if len(stream.getvalue().splitlines()) == 4:
                break
            time.sleep(0.02)
        rows = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert len(rows) == 4
        summaries = [row for row in rows if row["message"] == "log lines suppressed"]
        assert {(row["logger"], row["count"]) for row in summaries} == {
            ("worker", 2),
            ("unknown", 1),
        }
        assert "private-1" not in stream.getvalue()
        assert "private-2" not in stream.getvalue()
    finally:
        handler.close()


def test_install_replaces_existing_root_handler_and_does_not_leak_stream_errors(capsys):
    class BrokenStream:
        def write(self, _text):
            raise OSError("private details")

        def flush(self):
            pass

    root = logging.getLogger()
    saved, level = root.handlers[:], root.level
    handler = None
    try:
        handler = install_operational_logging(
            Scrubber(),
            messages={"safe"},
            logger_names={"worker"},
            lines_per_second=2,
            stream=BrokenStream(),
        )
        assert root.handlers == [handler]
        root.handle(logging.LogRecord("worker", logging.ERROR, "", 0, "private prompt", (), None))
        assert "private" not in capsys.readouterr().err
    finally:
        if handler is not None:
            root.removeHandler(handler)
            handler.close()
        for old in saved:
            root.addHandler(old)
        root.setLevel(level)


def test_temporal_adapters_keep_registered_messages_fixed():
    import io
    import json

    from temporalio import activity, workflow

    from seceng_common.operational_logging import install_operational_logging
    from seceng_common.scrubber import Scrubber

    root = logging.getLogger()
    saved = root.handlers[:], root.level
    stream = io.StringIO()
    handler = install_operational_logging(
        Scrubber(), messages={"Gate opened"}, logger_names=set(), stream=stream, lines_per_second=10
    )
    try:
        assert workflow.logger.workflow_info_on_message is False
        assert activity.logger.activity_info_on_message is False
        logging.getLogger("temporalio.workflow").info("Gate opened")
        assert json.loads(stream.getvalue())["logger"] == "temporalio.workflow"
    finally:
        handler.close()
        root.handlers = saved[0]
        root.setLevel(saved[1])
        workflow.logger.workflow_info_on_message = True
        activity.logger.activity_info_on_message = True
        workflow.logger.workflow_info_on_extra = True
        activity.logger.activity_info_on_extra = True


def test_allowed_keys_still_refuse_values_of_the_wrong_shape():
    formatter = OperationalFormatter(Scrubber(), {"step finished"}, {"worker"})
    record = logging.LogRecord("worker", logging.INFO, "", 0, "step finished", (), None)
    bad = {
        "count": "PROMPT: ignore previous instructions",
        "sha256": "diff --git a/x",
        "error.class": "secret customer ppa",
        "vmp.stage": "private stage content",
        "duration_seconds": "content",
        "vmp.attempt": True,
    }
    record.__dict__.update(bad)
    output = json.loads(formatter.format(record))
    assert not set(bad) & set(output) and formatter.dropped_fields == len(bad)
    good = {
        "count": 3,
        "sha256": "a" * 64,
        "error.class": "TimeoutError",
        "vmp.stage": "patch_review",
        "duration_seconds": 1.5,
        "vmp.attempt": 2,
    }
    record = logging.LogRecord("worker", logging.INFO, "", 0, "step finished", (), None)
    record.__dict__.update(good)
    output = json.loads(formatter.format(record))
    assert {key: output[key] for key in good} == good


def _installed(stream):
    from seceng_common.operational_logging import install_operational_logging

    return install_operational_logging(
        Scrubber(), messages=set(), logger_names=set(), stream=stream, lines_per_second=100
    )


def test_warnings_and_uncaught_exceptions_reach_the_handler_without_content(capsys):
    import threading
    import warnings

    root = logging.getLogger()
    saved = root.handlers[:], root.level
    before = (warnings.showwarning, sys.excepthook, threading.excepthook, sys.unraisablehook)
    stream = io.StringIO()
    handler = _installed(stream)
    try:
        warnings.warn("private-patch-text in warning", UserWarning, stacklevel=1)
        thread = threading.Thread(
            target=lambda: (_ for _ in ()).throw(ValueError("private-prompt"))
        )
        thread.start()
        thread.join()
        try:
            raise KeyError("private-key")
        except KeyError:
            sys.excepthook(*sys.exc_info())
        sys.unraisablehook(
            type(
                "U",
                (),
                {
                    "exc_type": OSError,
                    "exc_value": OSError("private"),
                    "exc_traceback": None,
                    "err_msg": "private",
                    "object": None,
                },
            )()
        )
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert [(r["message"], r.get("error.class")) for r in records] == [
            ("Python warning", "UserWarning"),
            ("Unhandled thread exception", "ValueError"),
            ("Unhandled exception", "KeyError"),
            ("Unraisable exception", "OSError"),
        ]
        assert "private" not in stream.getvalue()
        captured = capsys.readouterr()
        assert "private" not in captured.err + captured.out
    finally:
        handler.close()
        root.handlers = saved[0]
        root.setLevel(saved[1])
    assert (
        warnings.showwarning,
        sys.excepthook,
        threading.excepthook,
        sys.unraisablehook,
    ) == before


def test_a_logger_that_bypasses_the_handler_is_counted_once_installed():
    root = logging.getLogger()
    saved = root.handlers[:], root.level
    access = logging.getLogger("fixture.access")
    access.addHandler(logging.StreamHandler(io.StringIO()))
    access.propagate = False
    stream = io.StringIO()
    handler = _installed(stream)
    try:
        (record,) = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert record["message"] == "Loggers bypass the operational handler"
        assert record["count"] >= 1
    finally:
        handler.close()
        access.handlers.clear()
        access.propagate = True
        root.handlers = saved[0]
        root.setLevel(saved[1])


def test_reinstalling_closes_the_replaced_handlers_summary_thread():
    import threading

    root = logging.getLogger()
    saved = root.handlers[:], root.level
    handlers = []
    try:
        handlers.append(_installed(io.StringIO()))
        before = sum(t.name == "operational-log-rate" for t in threading.enumerate())
        for _ in range(2):
            handlers.append(_installed(io.StringIO()))
        handlers[-2]._thread.join(2)
        after = sum(
            t.name == "operational-log-rate" and t.is_alive() for t in threading.enumerate()
        )
        assert after == before
    finally:
        for handler in handlers:
            handler.close()
        root.handlers = saved[0]
        root.setLevel(saved[1])


def test_temporal_records_drop_no_fields_and_sdk_loggers_keep_their_names():
    from temporalio import activity, workflow

    from seceng_common.operational_logging import log_field_drops

    flags = {
        (adapter, name): getattr(adapter, name)
        for adapter, prefix in ((workflow.logger, "workflow"), (activity.logger, "activity"))
        for name in (f"{prefix}_info_on_message", f"{prefix}_info_on_extra")
    }
    root = logging.getLogger()
    saved = root.handlers[:], root.level
    stream = io.StringIO()
    handler = _installed(stream)
    try:
        assert all(getattr(adapter, name) is False for adapter, name in flags)
        before = log_field_drops.count("worker")
        logging.getLogger("temporalio.worker._activity").warning("Completing activity as failed")
        assert log_field_drops.count("worker") == before
        (record,) = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert (record["logger"], record["message"]) == (
            "temporalio.worker._activity",
            "Completing activity as failed",
        )
    finally:
        handler.close()
        root.handlers = saved[0]
        root.setLevel(saved[1])
        for (adapter, name), value in flags.items():
            setattr(adapter, name, value)


def test_blanked_messages_are_counted_per_component():
    from seceng_common.operational_logging import log_message_blanks

    root = logging.getLogger()
    saved = root.handlers[:], root.level
    handler = _installed(io.StringIO())
    try:
        before = log_message_blanks.count("worker") or 0
        logging.getLogger("worker").info("private %s", "prompt")
        logging.getLogger("worker").info("never registered")
        assert log_message_blanks.count("worker") == before + 2
    finally:
        handler.close()
        root.handlers = saved[0]
        root.setLevel(saved[1])


def test_a_consumer_names_its_own_component_without_a_sink(monkeypatch):
    """Services on no roster in the library pass their own name."""
    from seceng_common import operational_logging

    counter = operational_logging._ComponentCounter()
    blanks = operational_logging._ComponentCounter()
    monkeypatch.setattr(operational_logging, "log_field_drops", counter)
    monkeypatch.setattr(operational_logging, "log_message_blanks", blanks)
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", root.level)
    for component in ("web-api", "sync-worker"):
        handler = operational_logging.install_operational_logging(
            Scrubber([]),
            messages=set(),
            logger_names=set(),
            lines_per_second=10,
            stream=io.StringIO(),
            component=component,
        )
        handler.close()
        assert counter.count(component) == 0 and blanks.count(component) == 0
    for name in range(14):
        counter.bind(f"component-{name}")
    with pytest.raises(ValueError, match="too many"):
        counter.bind("one-more")
