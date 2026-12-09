"""Content-limited JSON logging primitives for the operational channel."""

from __future__ import annotations

import ast
import importlib.util
import json
import logging
import os
import re
import sys
import threading
import time
import warnings
from collections.abc import Callable, Iterable, Iterator
from contextlib import suppress
from datetime import UTC, datetime
from functools import cache, partial
from pathlib import Path
from types import TracebackType
from typing import Any

from seceng_common.schema import operational_attributes
from seceng_common.scrubber import Scrubber
from seceng_common.trace_context import current_traceparent

_STANDARD = frozenset(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,200}\Z")
STEP_DEBUG_LOGGER = "seceng.step_debug"
STEP_DEBUG_MESSAGE = "step activity queue wait"
_SUPPRESSED = "log lines suppressed"
logger = logging.getLogger(__name__)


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


class _ComponentCounter:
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


_FieldDropCounter = _ComponentCounter
log_field_drops = _ComponentCounter()
"""Operational log fields dropped by the formatter, per component."""
log_message_blanks = _ComponentCounter()
"""Messages replaced by "unclassified log message", per component."""


class OperationalFormatter(logging.Formatter):
    """Emit allowlisted messages and attributes without exception text or arguments.

    Callers register fixed messages at startup. Unrecognised or dynamically
    formatted messages are replaced so old call sites cannot export content,
    and each replacement is counted through ``blanked_messages_sink``.
    :func:`install_operational_logging` installs one on the root logger.
    """

    def __init__(
        self,
        scrubber: Scrubber,
        messages: set[str],
        logger_names: set[str],
        *,
        dropped_fields_sink: Callable[[int], None] | None = None,
        blanked_messages_sink: Callable[[int], None] | None = None,
    ) -> None:
        super().__init__()
        self._scrubber = scrubber
        self._messages = frozenset(messages) | {_SUPPRESSED}
        self._logger_names = frozenset(logger_names)
        self._lock = threading.Lock()
        self._dropped = 0
        self._dropped_fields_sink = dropped_fields_sink
        self._blanked_messages_sink = blanked_messages_sink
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
        if message_dropped and self._blanked_messages_sink is not None:
            with suppress(Exception):
                self._blanked_messages_sink(1)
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


class RateLimitedHandler(logging.StreamHandler[Any]):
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
        self._on_close: list[Callable[[], None]] = []

    def _report_expired(self, now: float, *, force: bool = False) -> None:
        for name, (started, _written, suppressed) in list(self._buckets.items()):
            if force or now - started >= 1:
                if suppressed:
                    summary = logging.LogRecord(name, logging.WARNING, "", 0, _SUPPRESSED, (), None)
                    summary.count = suppressed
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
        for undo in self._on_close:
            with suppress(Exception):
                undo()
        self._on_close.clear()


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

    Install before Sentry and before anything that wraps ``sys.excepthook``.
    Python warnings and uncaught exceptions (``sys.excepthook``,
    ``threading.excepthook``, ``sys.unraisablehook``) are logged through it as
    fixed messages with the error class only; closing the handler restores the
    previous hooks. Loggers with their own handlers or ``propagate=False`` still
    bypass it: their number is logged once, as a warning, so the application can
    route them. Temporal's SDK loggers and literal messages are registered.
    """
    logger_names = (
        logger_names
        | {STEP_DEBUG_LOGGER, "temporalio.core", "temporalio.workflow", "temporalio.activity"}
        | package_logger_names("seceng_common")
        | _temporal_logger_names()
    )
    _keep_temporal_messages_fixed()
    formatter = OperationalFormatter(
        scrubber,
        messages | package_messages("seceng_common") | _temporal_messages(),
        logger_names,
        dropped_fields_sink=log_field_drops.bind(component)
        if dropped_fields_sink is None
        else dropped_fields_sink,
        blanked_messages_sink=log_message_blanks.bind(component),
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
        if isinstance(existing, RateLimitedHandler):
            # A replaced handler's summary thread would otherwise run forever.
            existing.close()
    root.addHandler(handler)
    root.setLevel(level)
    handler._on_close.append(_install_hooks())
    if bypassing := _bypassing_loggers():
        logger.warning("Loggers bypass the operational handler", extra={"count": bypassing})
    return handler


def _bypassing_loggers() -> int:
    """Loggers whose records do not reach the root handler, or not only it.

    A propagating logger whose own handlers are all gated by a filter (Sentry's
    debug-only stderr handler) is not counted.
    """
    count = 0
    for candidate in list(logging.root.manager.loggerDict.values()):
        if not isinstance(candidate, logging.Logger) or candidate.disabled:
            continue
        handlers = [h for h in candidate.handlers if not isinstance(h, logging.NullHandler)]
        if not handlers:
            continue
        if candidate.propagate and (candidate.filters or all(h.filters for h in handlers)):
            continue
        count += 1
    return count


def _show_warning(
    message: Warning | str,
    category: type[Warning],
    filename: str,
    lineno: int,
    file: Any = None,
    line: str | None = None,
) -> None:
    name = category.__name__
    logger.warning(
        "Python warning", extra={"error.class": name if _NAME.fullmatch(name) else "Other"}
    )


def _excepthook(
    kind: type[BaseException], value: BaseException, traceback: TracebackType | None
) -> None:
    logger.critical("Unhandled exception", exc_info=(kind, value, traceback))


def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
    if args.exc_type is SystemExit or args.exc_value is None:
        return
    logger.error(
        "Unhandled thread exception", exc_info=(args.exc_type, args.exc_value, args.exc_traceback)
    )


def _unraisablehook(unraisable: Any) -> None:
    kind = unraisable.exc_type
    logger.warning(
        "Unraisable exception",
        exc_info=(kind, unraisable.exc_value, unraisable.exc_traceback) if kind else None,
    )


def _install_hooks() -> Callable[[], None]:
    """Route stderr-bound diagnostics through logging; return the undo."""
    previous = (warnings.showwarning, sys.excepthook, threading.excepthook, sys.unraisablehook)
    warnings.showwarning = _show_warning
    sys.excepthook = _excepthook
    threading.excepthook = _thread_excepthook
    sys.unraisablehook = _unraisablehook

    def undo() -> None:
        if warnings.showwarning is _show_warning:
            warnings.showwarning = previous[0]
        if sys.excepthook is _excepthook:
            sys.excepthook = previous[1]
        if threading.excepthook is _thread_excepthook:
            threading.excepthook = previous[2]
        if sys.unraisablehook is _unraisablehook:
            sys.unraisablehook = previous[3]

    return undo


_LOG_LEVELS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal"}
)
#: A receiver that names a logger: logger, log, _log, self.logger, audit_log, LOGGER, _l.
_LOGGER_RECEIVER = re.compile(r"_*(?:[a-z0-9]+_)*(?:log|logger|logging|l)\Z")
#: Module constants that hold messages chosen at run time, such as a refusal table.
_MESSAGE_CONSTANT = re.compile(r"[A-Z0-9_]*(?:MESSAGES?|REFUSALS)\Z")


def _keep_temporal_messages_fixed() -> None:
    """Stop Temporal's logger adapters adding execution details to records.

    Appended text would make every workflow and activity message differ from its
    registered literal, and the ``temporal_*`` extras are not allowed fields, so
    each record would count a dropped field. Workers add their own step fields.
    """
    try:
        from temporalio import activity, workflow
    except ImportError:
        return
    for adapter, prefix in ((workflow.logger, "workflow"), (activity.logger, "activity")):
        for flag in (f"{prefix}_info_on_message", f"{prefix}_info_on_extra"):
            setattr(adapter, flag, False)
        if hasattr(adapter, f"full_{prefix}_info_on_extra"):
            setattr(adapter, f"full_{prefix}_info_on_extra", False)


def _temporal_logger_names() -> set[str]:
    try:
        return package_logger_names("temporalio.worker", "temporalio.client")
    except (ValueError, ImportError):
        return set()


def _temporal_messages() -> frozenset[str]:
    """Temporal's own literal messages; one logged with arguments is still blanked."""
    try:
        return package_messages("temporalio.worker", "temporalio.client")
    except (ValueError, ImportError):
        return frozenset()


def _sources(packages: Iterable[str]) -> Iterator[tuple[str, Path]]:
    for package in packages:
        spec = importlib.util.find_spec(package)
        if spec is None:
            raise ValueError("unknown package")
        if spec.submodule_search_locations is None:
            if spec.origin:
                yield package, Path(spec.origin)
            continue
        for location in spec.submodule_search_locations:
            base = Path(location)
            for directory, subdirectories, files in os.walk(base):
                subdirectories[:] = [d for d in subdirectories if d.isidentifier()]
                relative = Path(directory).relative_to(base).parts
                for file in files:
                    if not file.endswith(".py") or not file[:-3].isidentifier():
                        continue
                    parts = (package, *relative, *([] if file == "__init__.py" else [file[:-3]]))
                    yield ".".join(parts), Path(directory) / file


def package_logger_names(*packages: str) -> set[str]:
    """Logger names of every module in installed packages, without importing them.

    Modules log through ``logging.getLogger(__name__)``, so registering these
    names keeps the logger field of first-party records.
    """
    names: set[str] = set(packages)
    names.update(name for name, _ in _sources(packages))
    return names


def _message_argument(node: ast.Call) -> ast.expr | None:
    """The message a logging call passes, positionally or as ``msg=``."""
    level = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
    position = 1 if level == "log" else 0
    if len(node.args) > position:
        return node.args[position]
    return next((k.value for k in node.keywords if k.arg == "msg"), None)


def _is_log_call(node: ast.AST, logging_names: set[str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Attribute):
        if node.func.attr not in _LOG_LEVELS | {"log"}:
            return False
        receiver = ast.unparse(node.func.value).rsplit(".", 1)[-1].lower()
        return bool(_LOGGER_RECEIVER.fullmatch(receiver))
    return isinstance(node.func, ast.Name) and node.func.id in logging_names


def _logging_imports(tree: ast.Module) -> set[str]:
    """Names bound by ``from logging import info, warning`` and the like."""
    return {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "logging"
        for alias in node.names
        if alias.name in _LOG_LEVELS | {"log"}
    }


def _strings(node: ast.AST) -> Iterator[str]:
    """String literals a message expression can evaluate to; f-string pieces are not messages."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value
    elif isinstance(node, ast.Call):
        # Only a lookup's default, as in ``_REFUSALS.get(code, "...")``, is a message.
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
            for argument in node.args[1:]:
                yield from _strings(argument)
    elif not isinstance(node, (ast.JoinedStr, ast.BinOp)):
        for child in ast.iter_child_nodes(node):
            yield from _strings(child)


@cache
def _messages_in(path: Path) -> frozenset[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported = _logging_imports(tree)
    found: set[str] = set()
    for node in ast.walk(tree):
        message: ast.AST | None = None
        if _is_log_call(node, imported):
            message = _message_argument(node)  # type: ignore[arg-type]
        elif (
            isinstance(node, ast.Call)
            and getattr(node.func, "id", getattr(node.func, "attr", "")) == "log_step_debug"
            and len(node.args) > 1
        ):
            message = node.args[1]
        if message is not None:
            found.update(_strings(message))
    for statement in tree.body:
        if isinstance(statement, ast.Assign):
            targets, value = statement.targets, statement.value
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            targets, value = [statement.target], statement.value
        else:
            continue
        if any(isinstance(t, ast.Name) and _MESSAGE_CONSTANT.fullmatch(t.id) for t in targets):
            found.update(_strings(value))
    return frozenset(found)


def package_messages(*packages: str) -> frozenset[str]:
    """Every fixed message installed packages log, read from their source without importing it.

    A message is a string literal given as a logging call's message (positionally
    or as ``msg=``, also inside a conditional or a ``.get`` default), as the
    message of ``log_step_debug``, or in a module constant whose name ends in
    ``MESSAGE``, ``MESSAGES`` or ``REFUSALS``. Registering these keeps a package's
    own records readable; a literal from source code can never carry content.
    """
    return frozenset().union(*(_messages_in(path) for _, path in _sources(packages)))


def unregistered_log_calls(paths: Iterable[str | Path], messages: Iterable[str]) -> list[str]:
    """Logging calls the operational formatter would blank, for repository tests.

    A call is reported when its message is not a string literal, when it
    passes format arguments, or when the literal is not registered. A call
    counts when its receiver names a logger (``logger``, ``log``, ``_log``,
    ``workflow.logger``, ``LOGGER``...) or it is a level function imported from
    ``logging``, at any level including ``warn`` and ``fatal``.
    """
    registered = frozenset(messages)
    problems: list[str] = []
    files: list[Path] = []
    for path in [Path(p) for p in paths]:
        files.extend(sorted(path.rglob("*.py")) if path.is_dir() else [path])
    for file in files:
        tree = ast.parse(file.read_text(encoding="utf-8"), filename=str(file))
        imported = _logging_imports(tree)
        for node in ast.walk(tree):
            if not _is_log_call(node, imported):
                continue
            assert isinstance(node, ast.Call)
            message = _message_argument(node)
            if message is None:
                continue
            position = 1 if getattr(node.func, "attr", getattr(node.func, "id", "")) == "log" else 0
            rest = node.args[position + 1 :]
            where = f"{file}:{node.lineno}"
            if not (isinstance(message, ast.Constant) and isinstance(message.value, str)):
                problems.append(f"{where}: message is not a string literal")
            elif rest:
                problems.append(f"{where}: message has format arguments")
            elif message.value not in registered:
                problems.append(f"{where}: message is not registered: {message.value!r}")
    return problems


def __getattr__(name: str) -> Any:
    # Derived from the package's own source on first use, so it cannot drift.
    if name == "SHARED_MESSAGES":
        return package_messages("seceng_common")
    raise AttributeError(name)
