"""Content-free child spans at explicit worker HTTP and subprocess boundaries."""

from __future__ import annotations

import logging
import os
import re
import subprocess
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext, suppress
from contextvars import ContextVar
from functools import wraps
from typing import TYPE_CHECKING, Any
from urllib.error import HTTPError
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from opentelemetry.trace import Tracer

    from seceng_common.scrubber import Scrubber

_active: ContextVar[Tracer | None] = ContextVar("seceng_worker_io_tracing", default=None)
_STEP_PATH = re.compile(
    r"/api/v1/pipeline/steps/[^/]+/(?P<route>status|start|input|output|evidence|artifacts"
    r"|artifacts/register|transcripts/index|transcript-executions/[^/]+|token-mailboxes/[^/]+(?:/ack)?)$"
)
_RELAY_PATHS = {"/api/v1/models", "/api/v1/chat/completions", "/api/v1/responses"}
_VERBS = {
    "git": {
        "-C",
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
    },
    "quilt": {"applied", "diff", "import", "new", "pop", "push", "refresh", "series", "top"},
    "sbuild": set(),
    "shred": {"--iterations=1"},
    "lxc": {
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
    },
}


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
    route = match["route"]
    if route.startswith(("transcript-executions/", "token-mailboxes/")):
        parts = route.split("/")
        parts[1] = "{execution_id}"
        route = "/".join(parts)
    return f"/api/v1/pipeline/steps/{{step_uid}}/{route}"


def _discard(_value: int) -> None:
    pass


def carry_worker_io[**P, R](fn: Callable[P, R]) -> Callable[P, R]:
    """Carry only the active span and its exporter into an owned worker thread."""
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
def recovery_spans(
    scrubber: Scrubber,
) -> Iterator[Callable[[dict[str, Any]], AbstractContextManager[Any]]]:
    """Attach background I/O only when a validated journal identifies the parent."""
    tracing = None
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "").strip()
    if endpoint:
        try:
            from seceng_common.tracing import local_tracing

            tracing, _ = local_tracing(
                endpoint,
                service_name="seceng-transcript-recovery",
                scrubber=scrubber,
                allowed_names=frozenset({"transcript.recovery"}),
            )
        except Exception:
            logging.getLogger(__name__).warning("step recovery tracing unavailable")

    def scope(identity: dict[str, Any]) -> AbstractContextManager[Any]:
        if tracing is None or not identity.get("traceparent"):
            return nullcontext()
        return tracing.span(
            "transcript.recovery",
            {"vmp.step_uid": identity["step_uid"]},
            parent_traceparent=identity["traceparent"],
        )

    try:
        yield scope
    finally:
        if tracing is not None:
            tracing.shutdown(timeout=1.0)


@contextmanager
def _span(
    tracer: Tracer,
    name: str,
    fields: dict[str, Any],
    *,
    http: bool,
    success_codes: tuple[int, ...] = (0,),
) -> Iterator[Callable[[int], None]]:
    from opentelemetry.trace import SpanKind, StatusCode

    try:
        span = tracer.start_span(
            name,
            attributes=fields,
            kind=SpanKind.CLIENT if http else SpanKind.INTERNAL,
            record_exception=False,
            set_status_on_exception=False,
        )
    except Exception:
        yield _discard
        return

    def complete(value: int) -> None:
        if type(value) is not int or not (-(2**31) <= value < 2**31):
            return
        with suppress(Exception):
            span.set_attribute("http.response.status_code" if http else "process.exit.code", value)
            failed = value >= 400 if http else value not in success_codes
            if failed:
                span.set_status(StatusCode.ERROR)

    try:
        yield complete
    except BaseException:
        with suppress(Exception):
            span.set_status(StatusCode.ERROR)
        raise
    finally:
        with suppress(Exception):
            span.end()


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
    args = [binary]
    if len(argv) > 1 and isinstance(argv[1], str) and argv[1] in _VERBS[binary]:
        args.append(argv[1])
    with _span(
        tracing,
        f"exec {binary}",
        {"process.command_args": args},
        http=False,
        success_codes=success_codes,
    ) as complete:
        try:
            yield complete
        except subprocess.CalledProcessError as exc:
            complete(exc.returncode)
            raise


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
        with http_span(request.method, request.url.path) as received:
            response = send(request)
            received(response.status_code)
            return response

    vars(traced)["_seceng_io"] = True
    vars(client)["_send_single_request"] = traced
    return client


def trace_s3_client[T](client: T, *, owned_transfers: bool = False) -> T:
    """Instrument the instance's botocore HTTP session below the retry loop."""
    try:
        from botocore.client import BaseClient
    except ImportError:
        return client

    if not isinstance(client, BaseClient) or client.meta.service_model.service_name != "s3":
        return client
    session = client._endpoint.http_session
    send = session.send
    if getattr(send, "_seceng_io", False):
        return client

    @wraps(send)
    def traced(request: Any) -> Any:
        with http_span(request.method, "", s3=True) as received:
            response = send(request)
            received(response.status_code)
            return response

    vars(traced)["_seceng_io"] = True
    # The transfer manager dispatches HEAD, GET and multipart PUT to its own
    # pools. Only a client constructed for this invocation may carry its owner.
    session.send = carry_worker_io(traced) if owned_transfers else traced
    return client
