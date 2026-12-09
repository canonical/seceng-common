"""Content-limited JSON logging primitives for the operational channel."""

from __future__ import annotations

import json
import logging
import re
import sys
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime
from functools import partial
from typing import Any

from seceng_common.schema import operational_attributes
from seceng_common.scrubber import Scrubber
from seceng_common.trace_context import current_traceparent

_STANDARD = frozenset(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,200}\Z")
STEP_DEBUG_LOGGER = "seceng.step_debug"
STEP_DEBUG_MESSAGE = "step activity queue wait"
_SUPPRESSED = "log lines suppressed"

SHARED_MESSAGES = frozenset(
    {
        "Export counters could not attach to Temporal metrics",
        "Invalid Temporal metrics port",
        "Log field counter could not attach to Temporal metrics",
        "Temporal metrics could not start",
        "model relay: handler raised; closing the connection",
        "model relay: over the connection limit; answering 503",
        "model relay: recording lifecycle failed",
        "model relay: recording lifecycle unavailable",
        "model relay: recording observer failed",
        "model relay: recording observer unavailable",
        "model relay: request refused",
        "model relay: request refused (400)",
        "model relay: request refused (411)",
        "model relay: request refused (413)",
        "model relay: response cut mid-stream",
        "model relay: upstream timed out (504)",
        "model relay: upstream unreachable (502)",
        "relay heartbeat unavailable",
        "relay service failed",
        "relay service started",
        "relay service stopped",
        "relay spool sweep failed",
        "relay tracing unavailable",
        "step recovery tracing unavailable",
        "Step transcript was not published",
        "Step transcript spools were not released",
        "Task queue polls cannot be read; the queue poll is unchecked",
    }
)
"""Fixed messages logged by this library, registered by every installed handler."""


_WORKER_COMPONENTS = frozenset(
    {
        "worker",
        "seceng-relay",
        "patch-orchestrator",
        "intake-agent",
        "patch-fetcher",
        "code-fetcher",
        "code-forensics",
        "backporting",
        "patch-review",
        "build",
        "patch-applier",
        "publishing-agent",
    }
)


class _FieldDropCounter:
    """Retain counts across handler replacements and publish deltas to the active meter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._totals: dict[str, int] = {}
        self._published: dict[str, int] = {}
        self._owner: object | None = None
        self._sink: Callable[[str, int], None] | None = None

    def bind(self, component: str) -> Callable[[int], None]:
        if component not in _WORKER_COMPONENTS:
            raise ValueError("unknown operational logging component")
        self._add(component, 0)
        return partial(self._add, component)

    def count(self, component: str) -> int | None:
        with self._lock:
            return self._totals.get(component)

    def _add(self, component: str, count: int) -> None:
        with self._lock:
            self._totals[component] = self._totals.get(component, 0) + count
            self._publish(component)

    def attach(self, owner: object, sink: Callable[[str, int], None]) -> None:
        with self._lock:
            if owner is not self._owner:
                self._owner = owner
                self._published.clear()
            self._sink = sink
            for component in self._totals:
                self._publish(component)

    def _publish(self, component: str) -> None:
        if self._sink is None:
            return
        total = self._totals[component]
        previous = self._published.get(component)
        if previous == total:
            return
        try:
            self._sink(component, total - (previous or 0))
        except Exception:
            return
        self._published[component] = total


log_field_drops = _FieldDropCounter()


class OperationalFormatter(logging.Formatter):
    """Emit allowlisted messages and attributes without exception text or arguments.

    Callers register fixed messages at startup. Unrecognised or dynamically
    formatted messages are replaced so old call sites cannot export content.
    This helper is not installed automatically.
    """

    def __init__(
        self,
        scrubber: Scrubber,
        messages: set[str],
        logger_names: set[str],
        *,
        dropped_fields_sink: Callable[[int], None] | None = None,
    ) -> None:
        super().__init__()
        self._scrubber = scrubber
        self._messages = frozenset(messages) | {_SUPPRESSED}
        self._logger_names = frozenset(logger_names)
        self._lock = threading.Lock()
        self._dropped = 0
        self._dropped_fields_sink = dropped_fields_sink
        self._dropped_messages = 0

    @property
    def dropped_fields(self) -> int:
        with self._lock:
            return self._dropped

    @property
    def dropped_messages(self) -> int:
        """Count messages replaced by the fixed unclassified message."""
        with self._lock:
            return self._dropped_messages

    def format(self, record: logging.LogRecord) -> str:
        extras = {key: value for key, value in record.__dict__.items() if key not in _STANDARD}
        # Summaries cover several requests and may be flushed by the next request's thread.
        if record.msg != _SUPPRESSED and (parent := current_traceparent()) is not None:
            _, extras["otel.trace_id"], extras["span_id"], _ = parent.split("-")
        fields, dropped = operational_attributes(extras, self._scrubber)
        if record.exc_info and record.exc_info[0]:
            error_class = record.exc_info[0].__name__
            if _NAME.fullmatch(error_class):
                fields["error.class"] = self._scrubber.text(error_class)
        message = record.msg if isinstance(record.msg, str) else ""
        message_dropped = False
        if message not in self._messages or record.args:
            message = "unclassified log message"
            message_dropped = True
        logger = (
            record.name
            if isinstance(record.name, str)
            and record.name in self._logger_names
            and _NAME.fullmatch(record.name)
            else "unknown"
        )
        with self._lock:
            self._dropped += dropped
            self._dropped_messages += int(message_dropped)
        if dropped and self._dropped_fields_sink is not None:
            # The redacted record must still reach the handler during a metrics outage.
            with suppress(Exception):
                self._dropped_fields_sink(dropped)
        result: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": {
                logging.DEBUG: "DEBUG",
                logging.INFO: "INFO",
                logging.WARNING: "WARNING",
                logging.ERROR: "ERROR",
                logging.CRITICAL: "CRITICAL",
            }.get(record.levelno, "OTHER"),
            "logger": self._scrubber.text(logger),
            "message": self._scrubber.text(message),
            **fields,
        }
        return json.dumps(result, ensure_ascii=True, allow_nan=False, separators=(",", ":"))

    def accepts_debug(self, name: str, message: str) -> bool:
        return name in self._logger_names and message in self._messages and message != _SUPPRESSED


class RateLimitedHandler(logging.StreamHandler):
    """Bound log volume per registered logger and summarize dropped lines.

    Unregistered names share one budget so arbitrary logger names cannot grow
    memory without bound. A background thread reports suppression even when
    the logger becomes idle. Output failures never print the original record.
    """

    def __init__(
        self,
        stream: Any,
        formatter: OperationalFormatter,
        logger_names: set[str],
        *,
        lines_per_second: int,
    ) -> None:
        if type(lines_per_second) is not int or lines_per_second <= 0:
            raise ValueError("lines_per_second must be positive")
        super().__init__(stream)
        self.setFormatter(formatter)
        self._known = frozenset(logger_names)
        self._limit = lines_per_second
        self._buckets: dict[str, tuple[float, int, int]] = {}
        self._stop_event = threading.Event()
        self._thread = threading.Thread(
            target=self._summarize, name="operational-log-rate", daemon=True
        )
        self._thread.start()

    def _report_expired(self, now: float, *, force: bool = False) -> None:
        for name, (started, _written, suppressed) in list(self._buckets.items()):
            if force or now - started >= 1:
                if suppressed:
                    summary = logging.LogRecord(name, logging.WARNING, "", 0, _SUPPRESSED, (), None)
                    summary.count = suppressed  # type: ignore[attr-defined]
                    super().emit(summary)
                del self._buckets[name]

    def emit(self, record: logging.LogRecord) -> None:
        try:
            now = time.monotonic()
            self._report_expired(now)
            name = (
                record.name
                if isinstance(record.name, str) and record.name in self._known
                else "unknown"
            )
            start, written, suppressed = self._buckets.get(name, (now, 0, 0))
            if written >= self._limit:
                self._buckets[name] = (start, written, suppressed + 1)
                return
            self._buckets[name] = (start, written + 1, suppressed)
            super().emit(record)
        except Exception:
            self.handleError(record)

    def step_debug(self, name: str, message: str, fields: dict[str, Any]) -> None:
        if isinstance(self.formatter, OperationalFormatter) and self.formatter.accepts_debug(
            name, message
        ):
            record = logging.LogRecord(name, logging.DEBUG, "", 0, message, (), None)
            record.__dict__.update(fields)
            self.handle(record)

    def _summarize(self) -> None:
        while not self._stop_event.wait(0.25):
            self.acquire()
            try:
                self._report_expired(time.monotonic())
            finally:
                self.release()

    def handleError(self, record: logging.LogRecord) -> None:
        """Do not send unfiltered record details to logging's stderr fallback."""

    def close(self) -> None:
        self._stop_event.set()
        self.acquire()
        try:
            self._report_expired(time.monotonic(), force=True)
            super().close()
        finally:
            self.release()


def install_operational_logging(
    scrubber: Scrubber,
    *,
    messages: set[str],
    logger_names: set[str],
    lines_per_second: int,
    level: int = logging.INFO,
    stream: Any = None,
    component: str = "worker",
    dropped_fields_sink: Callable[[int], None] | None = None,
) -> RateLimitedHandler:
    """Replace root handlers with one bounded JSON handler.

    Child loggers with their own handlers or propagation disabled must be
    configured separately by the application; installing a root handler cannot
    make those exports safe by itself.
    """
    logger_names = (
        logger_names
        | {STEP_DEBUG_LOGGER, "temporalio.core", "temporalio.workflow", "temporalio.activity"}
        | package_logger_names("seceng_common")
    )
    _keep_temporal_messages_fixed()
    formatter = OperationalFormatter(
        scrubber,
        messages
        | SHARED_MESSAGES
        | _core_messages()
        | {STEP_DEBUG_MESSAGE, "Worker HTTP request finished", "Worker command finished"},
        logger_names,
        dropped_fields_sink=log_field_drops.bind(component)
        if dropped_fields_sink is None
        else dropped_fields_sink,
    )
    handler = RateLimitedHandler(
        sys.stdout if stream is None else stream,
        formatter,
        logger_names,
        lines_per_second=lines_per_second,
    )
    root = logging.getLogger()
    for existing in root.handlers[:]:
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)
    return handler


_LOG_LEVELS = frozenset({"debug", "info", "warning", "error", "exception", "critical"})


def _keep_temporal_messages_fixed() -> None:
    """Stop Temporal's logger adapters appending execution details to messages.

    The appended text would make every workflow and activity message differ
    from its registered literal; the identifiers it carried are not lost,
    since the step context supplies them as fields.
    """
    try:
        from temporalio import activity, workflow
    except ImportError:
        return
    workflow.logger.workflow_info_on_message = False
    activity.logger.activity_info_on_message = False


def _core_messages() -> frozenset[str]:
    # The fixed replacements of seceng_common.temporal_runtime.CoreLogFilter.
    return frozenset(
        {
            "Temporal Core: nondeterminism detected",
            "Temporal Core: workflow task failed",
            "Temporal Core: activity task problem",
            "Temporal Core: task queue poll problem",
            "Temporal Core warning",
        }
    )


def package_logger_names(*packages: str) -> set[str]:
    """Logger names of every module in installed packages, without importing them.

    Modules log through ``logging.getLogger(__name__)``, so registering these
    names keeps the logger field of first-party records.
    """
    import importlib.util
    import os
    from pathlib import Path

    names: set[str] = set()
    for package in packages:
        spec = importlib.util.find_spec(package)
        if spec is None:
            raise ValueError("unknown package")
        names.add(package)
        for location in spec.submodule_search_locations or ():
            base = Path(location)
            for directory, subdirectories, files in os.walk(base):
                subdirectories[:] = [d for d in subdirectories if d.isidentifier()]
                relative = Path(directory).relative_to(base).parts
                for file in files:
                    if not file.endswith(".py") or not file[:-3].isidentifier():
                        continue
                    parts = (package, *relative, *([] if file == "__init__.py" else [file[:-3]]))
                    names.add(".".join(parts))
    return names


def unregistered_log_calls(paths: Any, messages: Any) -> list[str]:
    """Logging calls the operational formatter would blank, for repository tests.

    A call is reported when its message is not a string literal, when it
    passes format arguments, or when the literal is not registered. Only
    calls on names containing ``log`` are inspected, which covers the
    ``logger``, ``log`` and ``workflow.logger`` spellings used by workers.
    """
    import ast
    from pathlib import Path

    registered = frozenset(messages)
    problems: list[str] = []
    files: list[Path] = []
    for path in [Path(p) for p in paths]:
        files.extend(sorted(path.rglob("*.py")) if path.is_dir() else [path])
    for file in files:
        tree = ast.parse(file.read_text(encoding="utf-8"), filename=str(file))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            level = node.func.attr
            if level == "log":
                arguments = node.args[1:]
            elif level in _LOG_LEVELS:
                arguments = node.args
            else:
                continue
            if "log" not in ast.unparse(node.func.value).lower() or not arguments:
                continue
            message, rest = arguments[0], arguments[1:]
            where = f"{file}:{node.lineno}"
            if not (isinstance(message, ast.Constant) and isinstance(message.value, str)):
                problems.append(f"{where}: message is not a string literal")
            elif rest:
                problems.append(f"{where}: message has format arguments")
            elif message.value not in registered:
                problems.append(f"{where}: message is not registered: {message.value!r}")
    return problems
