"""Content-free child spans at explicit worker HTTP and subprocess boundaries."""

from __future__ import annotations

import logging
import re
import subprocess
import threading
import weakref
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager, suppress
from contextvars import ContextVar
from functools import wraps
from types import MappingProxyType
from typing import TYPE_CHECKING, Any
from urllib.error import HTTPError
from urllib.parse import urlsplit

from seceng_common.schema import SCHEMA_VERSION
from seceng_common.step_debug import carry_step_debug, log_step_debug
from seceng_common.trace_context import current_traceparent, valid_traceparent

if TYPE_CHECKING:
    from opentelemetry.trace import Span, Tracer

_active: ContextVar[Tracer | None] = ContextVar("seceng_worker_io_tracing", default=None)
#: The step routes the VMP API serves, after ``/api/v1/pipeline/steps/{step_uid}/``.
DEFAULT_STEP_ROUTES: tuple[str, ...] = (
    "status",
    "start",
    "input",
    "output",
    "evidence",
    "artifacts",
    "artifacts/register",
    "transcript",
    "token",
)
_RELAY_PATHS = {"/api/v1/models", "/api/v1/chat/completions", "/api/v1/responses"}
#: The executables whose commands get spans, and the literal verbs a span names.
DEFAULT_VERBS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "git": frozenset(
            {
                "add",
                "apply",
                "checkout",
                "clone",
                "commit",
                "diff",
                "fetch",
                "init",
                "log",
                "ls-remote",
                "rev-parse",
                "show",
                "status",
                "worktree",
            }
        ),
        "quilt": frozenset(
            {"applied", "diff", "import", "new", "pop", "push", "refresh", "series", "top"}
        ),
        "sbuild": frozenset(),
        "shred": frozenset({"--iterations=1"}),
        "lxc": frozenset(
            {
                "config",
                "delete",
                "exec",
                "file",
                "image",
                "info",
                "init",
                "launch",
                "list",
                "publish",
                "query",
                "start",
                "stop",
            }
        ),
    }
)
_BINARY = re.compile(r"[a-z0-9][a-z0-9._+-]{0,63}\Z")
_VERB = re.compile(r"-{0,2}[A-Za-z0-9][A-Za-z0-9._=+-]{0,63}\Z")
_ROUTE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}(?:/[a-z0-9][a-z0-9-]{0,31}){0,3}\Z")


def _step_path(routes: Iterable[str]) -> re.Pattern[str]:
    names = "|".join(re.escape(route) for route in sorted(routes, key=len, reverse=True))
    return re.compile(rf"/api/v1/pipeline/steps/[^/]+/(?P<route>{names})$")


_STEP_PATH = _step_path(DEFAULT_STEP_ROUTES)
_VERBS: Mapping[str, frozenset[str]] = DEFAULT_VERBS


def configure_worker_io(
    *,
    verbs: Mapping[str, Iterable[str]] | None = None,
    step_routes: Iterable[str] | None = None,
) -> None:
    """Name this worker's own commands and VMP step routes, once at start-up.

    ``verbs`` maps each executable whose commands get a span to the literal
    verbs a span may name; ``step_routes`` lists the routes under
    ``/api/v1/pipeline/steps/{step_uid}/`` a VMP span names and a trace context
    may be refined for. Either replaces its default (:data:`DEFAULT_VERBS`,
    :data:`DEFAULT_STEP_ROUTES`); extend a default to keep it. Every name is a
    bounded token, so a span never carries free text.
    """
    global _STEP_PATH, _VERBS
    if verbs is not None:
        if isinstance(verbs, (str, bytes)) or len(verbs) > 32:
            raise ValueError("invalid command verbs")
        table: dict[str, frozenset[str]] = {}
        for binary, names in verbs.items():
            values = frozenset(names) if not isinstance(names, (str, bytes)) else None
            if (
                not isinstance(binary, str)
                or not _BINARY.fullmatch(binary)
                or values is None
                or len(values) > 64
                or not all(isinstance(v, str) and _VERB.fullmatch(v) for v in values)
            ):
                raise ValueError("invalid command verbs")
            table[binary] = values
        _VERBS = MappingProxyType(table)
    if step_routes is not None:
        routes = tuple(step_routes) if not isinstance(step_routes, (str, bytes)) else ()
        if (
            not routes
            or len(routes) > 64
            or not all(isinstance(r, str) and _ROUTE.fullmatch(r) for r in routes)
        ):
            raise ValueError("invalid step routes")
        _STEP_PATH = _step_path(routes)


def current_worker_tracer() -> Tracer | None:
    return _active.get()


@contextmanager
def worker_io_tracing(tracer: Tracer) -> Iterator[None]:
    """Use the worker's isolated exporter in the current execution context."""
    token = _active.set(tracer)
    try:
        yield
    finally:
        _active.reset(token)


def _http_path(url: str) -> str | None:
    try:
        path = urlsplit(url).path
    except ValueError:
        return None
    if path in _RELAY_PATHS:
        return path
    match = _STEP_PATH.fullmatch(path)
    if not match:
        return None
    return f"/api/v1/pipeline/steps/{{step_uid}}/{match['route']}"


def _discard(_value: int) -> None:
    pass


def carry_worker_io[**P, R](fn: Callable[P, R]) -> Callable[P, R]:
    """Carry only this step's span, exporter and scoped diagnostics into its worker thread."""
    fn = carry_step_debug(fn)
    tracer = _active.get()
    if tracer is None:
        return fn
    from opentelemetry import trace

    parent = trace.get_current_span()

    @wraps(fn)
    def call(*args: P.args, **kwargs: P.kwargs) -> R:
        with (
            worker_io_tracing(tracer),
            trace.use_span(
                parent, end_on_exit=False, record_exception=False, set_status_on_exception=False
            ),
        ):
            return fn(*args, **kwargs)

    return call


@contextmanager
def _current_span(
    tracer: Tracer, name: str, fields: dict[str, Any], *, client: bool = False
) -> Iterator[Span | None]:
    from opentelemetry.trace import SpanKind, StatusCode

    stack = ExitStack()
    try:
        span = stack.enter_context(
            tracer.start_as_current_span(
                name,
                attributes={**fields, "vmp.schema_version": SCHEMA_VERSION},
                kind=SpanKind.CLIENT if client else SpanKind.INTERNAL,
                record_exception=False,
                set_status_on_exception=False,
            )
        )
    except Exception:
        yield None
        return
    try:
        yield span
    except BaseException:
        with suppress(Exception):
            span.set_status(StatusCode.ERROR)
        raise
    finally:
        with suppress(Exception):
            stack.close()


@contextmanager
def fixed_operation(name: str, *, allowed_names: frozenset[str]) -> Iterator[None]:
    """Mirror a worker's reviewed transcript operation without accepting any of its content."""
    tracer = _active.get()
    if tracer is None or name not in allowed_names:
        yield
        return
    from opentelemetry.trace import StatusCode

    with _current_span(tracer, name, {}) as span:
        yield
        if span is not None:
            with suppress(Exception):
                span.set_status(StatusCode.OK)


@contextmanager
def _span(
    tracer: Tracer,
    name: str,
    fields: dict[str, Any],
    *,
    http: bool,
    success_codes: tuple[int, ...] = (0,),
) -> Iterator[Callable[[int], None]]:
    from opentelemetry.trace import StatusCode

    with _current_span(tracer, name, fields, client=http) as span:
        failed: bool | None = None

        def complete(value: int) -> None:
            nonlocal failed
            if span is None or type(value) is not int or not (-(2**31) <= value < 2**31):
                return
            with suppress(Exception):
                key = "http.response.status_code" if http else "process.exit.code"
                span.set_attribute(key, value)
                failed = value >= 400 if http else value not in success_codes
                if failed:
                    span.set_status(StatusCode.ERROR)

        try:
            yield complete
            if span is not None and failed is False:
                with suppress(Exception):
                    span.set_status(StatusCode.OK)
        finally:
            log_step_debug(
                logging.getLogger(__name__),
                "Worker HTTP request finished" if http else "Worker command finished",
            )


@contextmanager
def http_span(method: str, url: str, *, s3: bool = False) -> Iterator[Callable[[int], None]]:
    """Trace one send. An object-store path can contain private object and bucket names."""
    tracing = _active.get()
    if tracing is None:
        yield _discard
        return
    path = "/{bucket}/{key}" if s3 else _http_path(url)
    fields = {}
    if path is not None:
        fields["url.path"] = path
    if method in {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}:
        fields["http.request.method"] = method
    with _span(tracing, "http.request", fields, http=True) as complete:
        try:
            yield complete
        except HTTPError as exc:
            complete(exc.code)
            raise


@contextmanager
def command_span(
    argv: Sequence[str], *, success_codes: tuple[int, ...] = (0,)
) -> Iterator[Callable[[int], None]]:
    """Allow only known executables and literal CLI verbs from the first two arguments."""
    tracing = _active.get()
    if tracing is None or not argv or not isinstance(argv[0], str):
        yield _discard
        return
    binary = argv[0].rsplit("/", 1)[-1]
    if binary not in _VERBS:
        yield _discard
        return
    fields = {"process.executable.name": binary}
    verb = _verb(binary, argv)
    if verb in _VERBS[binary]:
        fields["vmp.command_verb"] = verb
    with _span(
        tracing,
        f"exec {binary}",
        fields,
        http=False,
        success_codes=success_codes,
    ) as complete:
        try:
            yield complete
        except subprocess.CalledProcessError as exc:
            complete(exc.returncode)
            raise


def _verb(binary: str, argv: Sequence[str]) -> str | None:
    """The subcommand, after git's ``-C <dir>`` and ``-c <name=value>`` options."""
    index = 1
    if binary == "git":
        while index + 1 < len(argv) and argv[index] in {"-C", "-c"}:
            index += 2
    verb = argv[index] if len(argv) > index else None
    return verb if isinstance(verb, str) else None


def traced_run(argv: Sequence[str], **options: Any) -> subprocess.CompletedProcess[Any]:
    """Preserve subprocess.run's output and exceptions at owned command sites."""
    with command_span(argv) as exited:
        result = subprocess.run(argv, **options)
        exited(result.returncode)
        return result


def trace_httpx_client[T](client: T) -> T:
    """Instrument this sync client's individual sends, including followed redirects."""
    import httpx
    from httpx._client import Client

    if not isinstance(client, Client):
        return client
    # The pinned HTTPX dispatches every request through this method after auth
    # and redirect handling. Wrapping here preserves transport/proxy selection.
    send = client._send_single_request
    if getattr(send, "_seceng_io", False):
        return client

    @wraps(send)
    def traced(request: httpx.Request) -> httpx.Response:
        with http_span(request.method, str(request.url)) as received:
            # Only refine an already authorized same-trace VMP callback header. Object stores,
            # provider redirects and other origins receive no new correlation capability.
            supplied = valid_traceparent(request.headers.get("traceparent"))
            if (
                supplied
                and "authorization" in request.headers
                and _STEP_PATH.fullmatch(request.url.path)
            ):
                active = current_traceparent()
                if active is not None and active[3:35] == supplied[3:35]:
                    request.headers["traceparent"] = active
            response = send(request)
            received(response.status_code)
            return response

    vars(traced)["_seceng_io"] = True
    vars(client)["_send_single_request"] = traced
    return client


_traced_s3: weakref.WeakSet[Any] = weakref.WeakSet()
_s3_attempts = threading.local()


def trace_s3_client[T](client: T, *, owned_transfers: bool = False) -> T:
    """Trace each S3 HTTP attempt, below the retry loop, through botocore's public events.

    ``before-send`` starts a client span and ``needs-retry``, which botocore emits
    after every attempt, ends it with the status. The transfer manager sends from
    its own threads: only a client constructed for this invocation may pass
    ``owned_transfers``, which gives those attempts this context's parent.
    """
    try:
        from botocore.client import BaseClient
    except ImportError:
        return client

    if not isinstance(client, BaseClient) or client.meta.service_model.service_name != "s3":
        return client
    if client in _traced_s3:
        return client
    from opentelemetry import trace

    owner = (_active.get(), trace.get_current_span()) if owned_transfers else None

    def started(request: Any, **_kwargs: Any) -> None:
        tracer, parent = owner if owner is not None else (_active.get(), trace.get_current_span())
        if tracer is None:
            return
        with suppress(Exception):
            fields = {"url.path": "/{bucket}/{key}", "vmp.schema_version": SCHEMA_VERSION}
            if request.method in {"GET", "HEAD", "POST", "PUT", "DELETE"}:
                fields["http.request.method"] = request.method
            span = tracer.start_span(
                "http.request",
                context=trace.set_span_in_context(parent),
                kind=trace.SpanKind.CLIENT,
                attributes=fields,
                record_exception=False,
                set_status_on_exception=False,
            )
            _attempts().append(span)

    def finished(response: Any = None, caught_exception: Any = None, **_kwargs: Any) -> None:
        stack = _attempts()
        if not stack:
            return
        span = stack.pop()
        with suppress(Exception):
            status = getattr(response[0], "status_code", None) if response else None
            if type(status) is int:
                span.set_attribute("http.response.status_code", status)
            failed = caught_exception is not None or (type(status) is int and status >= 400)
            span.set_status(trace.StatusCode.ERROR if failed else trace.StatusCode.OK)
        with suppress(Exception):
            span.end()
        log_step_debug(logging.getLogger(__name__), "Worker HTTP request finished")

    client.meta.events.register("before-send.s3", started)
    client.meta.events.register("needs-retry.s3", finished)
    _traced_s3.add(client)
    return client


def _attempts() -> list[Any]:
    stack: list[Any] | None = getattr(_s3_attempts, "stack", None)
    if stack is None:
        stack = _s3_attempts.stack = []
    return stack
