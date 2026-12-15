"""Temporal Core logging must pass through the operational privacy boundary."""

import io
import json
import logging
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

pytest.importorskip("temporalio")

from seceng_common import temporal_runtime
from seceng_common.operational_logging import OperationalFormatter
from seceng_common.scrubber import Scrubber


@pytest.mark.parametrize("port", [None, "", 0, "0", -1, "x", 65536, True])
def test_disabled_or_invalid_metrics_still_forward_core_logs(monkeypatch, port):
    runtime = MagicMock()
    monkeypatch.setattr(temporal_runtime, "Runtime", runtime)
    assert temporal_runtime.create_temporal_runtime(port) is runtime.return_value
    config = runtime.call_args.kwargs["telemetry"]
    assert config.metrics is None
    forwarding = config.logging.forwarding
    assert forwarding.logger.name == "temporalio.core"
    assert not forwarding.append_target_to_name
    assert not forwarding.prepend_target_on_message
    assert not forwarding.append_log_fields_to_message


def test_metrics_listener_retains_existing_bind(monkeypatch):
    runtime = MagicMock()
    monkeypatch.setattr(temporal_runtime, "Runtime", runtime)
    temporal_runtime.create_temporal_runtime("9000")
    assert runtime.call_args.kwargs["telemetry"].metrics.bind_address == "0.0.0.0:9000"


def test_metrics_failure_retries_with_safe_logging_and_no_metrics(monkeypatch, caplog):
    fallback = object()
    runtime = MagicMock(side_effect=[RuntimeError("private address"), fallback])
    monkeypatch.setattr(temporal_runtime, "Runtime", runtime)
    result = temporal_runtime.create_temporal_runtime(9000)
    assert result is fallback
    assert runtime.call_count == 2
    first, second = (call.kwargs["telemetry"] for call in runtime.call_args_list)
    assert first.metrics is not None and second.metrics is None
    assert first.logging == second.logging
    assert "Temporal metrics could not start" in caplog.text
    assert "private address" not in caplog.text


def test_logging_runtime_failure_is_not_silenced(monkeypatch):
    runtime = MagicMock(side_effect=RuntimeError("cannot create runtime"))
    monkeypatch.setattr(temporal_runtime, "Runtime", runtime)
    with pytest.raises(RuntimeError, match="cannot create runtime"):
        temporal_runtime.create_temporal_runtime()
    assert runtime.call_count == 1


def test_forwarded_core_message_and_fields_are_filtered(monkeypatch):
    runtime = MagicMock()
    monkeypatch.setattr(temporal_runtime, "Runtime", runtime)
    temporal_runtime.create_temporal_runtime()
    forwarding = runtime.call_args.kwargs["telemetry"].logging.forwarding
    core_logger = forwarding.logger
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(OperationalFormatter(Scrubber(), set(), {"temporalio.core"}))
    old_handlers, old_level, old_propagate = (
        core_logger.handlers[:],
        core_logger.level,
        core_logger.propagate,
    )
    core_logger.handlers, core_logger.level, core_logger.propagate = (
        [handler],
        logging.WARNING,
        False,
    )
    try:
        entry = SimpleNamespace(
            level=logging.WARNING,
            target="private-target",
            message="private prompt and token",
            fields={"TaskToken": "private-token"},
            time=time.time(),
        )
        forwarding._on_logs([entry])
    finally:
        core_logger.handlers, core_logger.level, core_logger.propagate = (
            old_handlers,
            old_level,
            old_propagate,
        )
        handler.close()
    output = stream.getvalue()
    assert json.loads(output)["message"] == "unclassified log message"
    assert "private" not in output and "TaskToken" not in output


def test_native_listener_counts_early_and_concurrent_fields_without_content(monkeypatch):
    import socket
    from concurrent.futures import ThreadPoolExecutor
    from urllib.request import urlopen

    from seceng_common import operational_logging

    counter = operational_logging._FieldDropCounter()
    monkeypatch.setattr(operational_logging, "log_field_drops", counter)
    monkeypatch.setattr(temporal_runtime, "log_field_drops", counter)
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", root.level)
    for invalid in ("Private Deployment", "", "9-starts-with-a-digit", "x" * 64):
        with pytest.raises(ValueError, match="invalid operational logging component"):
            counter.bind(invalid)
    handler = operational_logging.install_operational_logging(
        Scrubber([]),
        messages={"event"},
        logger_names={"fixture"},
        lines_per_second=100,
        stream=io.StringIO(),
        component="patch-fetcher",
    )
    try:

        def emit(_):
            logging.getLogger("fixture").warning(
                "event", extra={"private-key": "secret-value", "count": 3}
            )

        emit(0)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        runtime = temporal_runtime.create_temporal_runtime(port)
        temporal_runtime.attach_export_counters(runtime)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(emit, range(8)))
        with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as response:
            scrape = response.read().decode()
        samples = [
            line for line in scrape.splitlines() if line.startswith("vmp_log_fields_dropped_total{")
        ]
        assert (
            len(samples) == 1
            and 'component="patch-fetcher"' in samples[0]
            and samples[0].endswith(" 9")
        )
        assert "private-key" not in scrape and "secret-value" not in scrape
        assert "private-key" not in handler.stream.getvalue()
    finally:
        handler.close()


def test_core_records_keep_a_fixed_readable_message():
    import io
    import json
    import logging

    from seceng_common.operational_logging import install_operational_logging
    from seceng_common.scrubber import Scrubber
    from seceng_common.temporal_runtime import (
        CORE_DEFAULT_MESSAGE,
        CORE_MESSAGES,
        install_core_log_filter,
    )

    root = logging.getLogger()
    saved = root.handlers[:], root.level
    stream = io.StringIO()
    handler = install_operational_logging(
        Scrubber(), messages=set(), logger_names=set(), stream=stream, lines_per_second=10
    )
    try:
        install_core_log_filter()
        install_core_log_filter()
        core = logging.getLogger("temporalio.core")
        assert sum(type(f).__name__ == "CoreLogFilter" for f in core.filters) == 1
        core.warning("Failing workflow task run_id=%s private-workflow", "x")
        core.warning("Nondeterminism error in private-workflow")
        core.warning("something else private")
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert [(r["logger"], r["message"]) for r in records] == [
            ("temporalio.core", "Temporal Core: workflow task failed"),
            ("temporalio.core", "Temporal Core: nondeterminism detected"),
            ("temporalio.core", CORE_DEFAULT_MESSAGE),
        ]
        assert "private" not in stream.getvalue()
        assert {m for _, m in CORE_MESSAGES} | {CORE_DEFAULT_MESSAGE} <= {
            "Temporal Core: nondeterminism detected",
            "Temporal Core: workflow task failed",
            "Temporal Core: activity task problem",
            "Temporal Core: task queue poll problem",
            "Temporal Core warning",
        }
    finally:
        handler.close()
        root.handlers = saved[0]
        root.setLevel(saved[1])
