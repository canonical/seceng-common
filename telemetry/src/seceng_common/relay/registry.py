"""Bounded per-sandbox relay registrations behind the relay's control service.

This registry does not authenticate callers: the control service
(:mod:`seceng_common.relay.control`) authenticates the worker and ties each
registration to the worker's connection. The service must also protect the
spool root's ancestors.
"""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import re
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from functools import partial
from pathlib import Path

import httpx

from seceng_common.names import ATTRIBUTION as _ATTRIBUTION
from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.capture import CaptureResult, RelayCapture
from seceng_common.relay.fs import private_directory
from seceng_common.relay.http import (
    SHED_COUNTS,
    HostBudget,
    SlotPriority,
    SpanFactory,
    model_relay,
)
from seceng_common.relay.merge import LATE_SUFFIX
from seceng_common.relay.metrics import RelayMetrics
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber
from seceng_common.trace_context import valid_span_id, valid_traceparent

logger = logging.getLogger(__name__)

#: A sandbox's name; one ending in ``LATE_SUFFIX`` would name another's late spool.
_SANDBOX = re.compile(rf"(?!.*{re.escape(LATE_SUFFIX)}\Z)[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}}\Z")
#: How long a deregistered sandbox's recording may take to drain before its
#: registration slot is reported as stuck. It stays held: the resources it
#: names are still in use.
_RETIRE_SECONDS = 300.0
#: How long deregistration waits for calls still in flight upstream. Their end
#: depends on the provider, so the wait stays short; finishing the records and
#: draining the spool, which is local work, gets the rest of the drain timeout.
INFLIGHT_SECONDS = 2.0


class RegistrationError(Exception):
    """A relay registration cannot safely be created or closed."""


@dataclass(frozen=True)
class CaptureLimits:
    """Explicit bounds on per-registration memory and recording."""

    max_active: int
    queue_size: int
    max_chunk_bytes: int
    max_request_bytes: int
    max_response_bytes: int
    max_event_bytes: int
    max_record_bytes: int
    #: One sandbox's spool, after prefix deduplication.
    max_spool_bytes: int = 256 * 1024 * 1024

    def __post_init__(self) -> None:
        if any(type(value) is not int or value <= 0 for value in vars(self).values()):
            raise ValueError("invalid relay capture limits")


@dataclass
class _Registration:
    listener: AbstractContextManager[Path]
    capture: RelayCapture


class _UnavailableSpool(AsyncRelaySpool):
    """Keep model forwarding alive when the recording thread cannot start."""

    def __init__(self) -> None:
        self._count_lock = threading.Lock()
        self._count = 0

    def submit(self, record: bytes) -> bool:
        with self._count_lock:
            self._count += 1
        return False

    def close(self, timeout: float | None) -> bool:
        return False

    def cut_by(self, deadline: float) -> None:
        pass

    def cut(self, timeout: float) -> bool:
        return False

    @property
    def was_cut(self) -> bool:
        return False

    def wait_written(self, timeout: float) -> bool:
        return True

    @property
    def finished(self) -> bool:
        return True

    @property
    def rejected(self) -> int:
        with self._count_lock:
            return self._count

    @property
    def dropped(self) -> int:
        with self._count_lock:
            return self._count


class RelayRegistry:
    """Create isolated listeners and exclusive spools for explicitly named sandboxes.

    The owner must choose a unique sandbox name for each execution; an existing
    spool is never reused. The registry retains failed or unclaimed spools for
    recovery. A spool deregistration reports drained and usable is whole. One
    reported usable but not drained was cut, with calls still running or records
    not yet written by the drain deadline: it holds every record written before
    the cut, as its durable prefix, and the records after it go to
    ``<sandbox>.late.jsonl`` beside it, kept for recovery. Otherwise the spool
    must not be merged. ``budget``, if given, bounds the connections and request
    bodies of every listener together.

    Deregistration takes at most ``drain_timeout``: calls still in flight get
    ``INFLIGHT_SECONDS`` of it, and writing the spool gets the rest.
    """

    def __init__(
        self,
        root: Path,
        *,
        api_key: str,
        max_registrations: int,
        limits: CaptureLimits,
        drain_timeout: float,
        transport: httpx.BaseTransport | None = None,
        span_builder: Callable[[str, str], SpanFactory] | None = None,
        key_name: str | None = None,
        budget: HostBudget | None = None,
    ) -> None:
        if not isinstance(api_key, str) or not api_key:
            raise ValueError("missing relay credential")
        if type(max_registrations) is not int or max_registrations <= 0:
            raise ValueError("invalid registration limit")
        if type(drain_timeout) not in (int, float) or not 0 <= drain_timeout <= 300:
            raise ValueError("invalid drain timeout")
        self.metrics = RelayMetrics()
        self._root = root
        self._api_key = api_key
        self._key_name = key_name
        self._max_registrations = max_registrations
        self._limits = limits
        self._drain_timeout = drain_timeout
        self._transport = transport
        self._span_builder = span_builder
        self._budget = budget
        self._lock = threading.RLock()
        self._closed = False
        self._registrations: dict[tuple[str, str], _Registration] = {}
        self._retiring: set[tuple[str, str]] = set()

    @staticmethod
    def _private_dir(fd: int) -> bool:
        return private_directory(os.fstat(fd))

    def _step_dir(self, step_uid: str) -> Path:
        root_fd = os.open(self._root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if not self._private_dir(root_fd):
                raise RegistrationError("unsafe relay spool root")
            try:
                os.mkdir(step_uid, 0o700, dir_fd=root_fd)
                os.fsync(root_fd)
            except FileExistsError:
                pass
            step_fd = os.open(
                step_uid, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd
            )
            try:
                if not self._private_dir(step_fd):
                    raise RegistrationError("unsafe relay step directory")
            finally:
                os.close(step_fd)
        finally:
            os.close(root_fd)
        return self._root / step_uid

    def register(
        self,
        *,
        step_uid: str,
        sandbox: str,
        role: str,
        conversation: str,
        key_name: str,
        attempt: int,
        traceparent: str | None = None,
        parent_span_id: str | None = None,
    ) -> Path:
        """Register one uniquely named sandbox, returning its private listener."""
        try:
            if not isinstance(step_uid, str) or str(uuid.UUID(step_uid)) != step_uid:
                raise ValueError
            if not isinstance(sandbox, str) or not _SANDBOX.fullmatch(sandbox):
                raise ValueError
            if (
                any(
                    not isinstance(value, str) or not _ATTRIBUTION.fullmatch(value)
                    for value in (role, conversation, key_name)
                )
                or type(attempt) is not int
                or attempt < 0
                or (parent_span_id is not None and not valid_span_id(parent_span_id))
            ):
                raise ValueError
        except (ValueError, TypeError):
            raise RegistrationError("invalid relay registration identity") from None
        identity = (step_uid, sandbox)
        parent = valid_traceparent(traceparent)
        with self._lock:
            if self._closed:
                raise RegistrationError("relay registry is closed")
            if identity in self._registrations or identity in self._retiring:
                raise RegistrationError("relay registration already active")
            if len(self._registrations) + len(self._retiring) >= self._max_registrations:
                raise RegistrationError("relay registration limit reached")
            try:
                try:
                    directory = self._step_dir(step_uid)
                    spool_path = directory / f"{sandbox}.jsonl"
                    if os.path.lexists(spool_path):
                        raise RegistrationError("relay spool already exists")
                    priority = self._budget.priority() if self._budget is not None else None
                    sink = self._spool_sink(spool_path, priority)
                except OSError as exc:
                    if exc.errno not in {errno.ENOSPC, errno.EDQUOT, errno.EROFS, errno.EIO}:
                        raise
                    sink = _UnavailableSpool()
                try:
                    capture = RelayCapture(
                        sink,
                        role=role,
                        conversation=conversation,
                        key_name=self._key_name or key_name,
                        attempt=attempt,
                        max_active=self._limits.max_active,
                        queue_size=self._limits.queue_size,
                        max_chunk_bytes=self._limits.max_chunk_bytes,
                        max_request_bytes=self._limits.max_request_bytes,
                        max_response_bytes=self._limits.max_response_bytes,
                        max_event_bytes=self._limits.max_event_bytes,
                        parent_span_id=parent_span_id,
                        budget=self._budget,
                        priority=priority,
                    )
                    span_factory = None
                    if self._span_builder is not None and parent is not None:
                        with contextlib.suppress(Exception):
                            span_factory = self._span_builder(step_uid, parent)
                    listener = model_relay(
                        api_key=self._api_key,
                        transport=self._transport,
                        observer_factory=capture,
                        observer_drain_timeout=min(self._drain_timeout, INFLIGHT_SECONDS),
                        span_factory=span_factory,
                        metrics=self.metrics,
                        budget=self._budget,
                    )
                    socket = listener.__enter__()
                except BaseException:
                    sink.close(self._drain_timeout)
                    raise
            except (OSError, ValueError) as exc:
                raise RegistrationError("cannot create relay registration") from exc
            self._registrations[identity] = _Registration(listener, capture)
            return socket

    @property
    def active(self) -> int:
        """Registrations whose sandbox still has its listener: a restart would cut them."""
        with self._lock:
            return len(self._registrations)

    def _spool_sink(self, path: Path, priority: SlotPriority | None) -> AsyncRelaySpool:
        def open_spool(path: Path) -> RelaySpool:
            return RelaySpool(
                path,
                Scrubber([self._api_key]),
                max_record_bytes=self._limits.max_record_bytes,
                max_total_bytes=self._limits.max_spool_bytes,
                prefix_histories=True,
            )

        spool = open_spool(path)
        try:
            return AsyncRelaySpool(
                spool,
                max_record_bytes=self._limits.max_record_bytes,
                record_slot=partial(self._budget.record_slot, priority)
                if self._budget is not None
                else None,
                late_spool=lambda: open_spool(path.with_name(path.stem + LATE_SUFFIX + ".jsonl")),
            )
        except Exception:
            spool.close()
            return _UnavailableSpool()

    def load(self) -> dict[str, int]:
        """What the host budget shed or degraded since the relay started; zero without one."""
        if self._budget is None:
            return dict.fromkeys(SHED_COUNTS, 0)
        return self._budget.counts()

    def deregister(self, *, step_uid: str, sandbox: str) -> CaptureResult:
        """Stop a listener and drain its spool; retain the file for the worker.

        The drain runs outside the registry lock, so one slow sandbox never
        delays another's registration; its slot stays taken until it drains.
        """
        identity = (step_uid, sandbox)
        deadline = time.monotonic() + self._drain_timeout
        with self._lock:
            entry = self._registrations.pop(identity, None)
            if entry is None:
                raise RegistrationError("relay registration is not active")
            self._retiring.add(identity)
        finished = False
        try:
            try:
                # Its records go first from here: the drain must not wait for other boxes'.
                entry.capture.prioritise()
                entry.listener.__exit__(None, None, None)
            finally:
                result = entry.capture.close(max(0.0, deadline - time.monotonic()))
            finished = result.drained and entry.capture.spool_finished
        finally:
            if finished:
                with self._lock:
                    self._retiring.discard(identity)
            else:
                threading.Thread(target=self._drain, args=(identity, entry), daemon=True).start()
        return result

    def _drain(self, identity: tuple[str, str], entry: _Registration) -> None:
        deadline = time.monotonic() + _RETIRE_SECONDS
        while time.monotonic() < deadline:
            if entry.capture.close(1).drained and entry.capture.spool_finished:
                with self._lock:
                    self._retiring.discard(identity)
                return
            time.sleep(0.1)
        logger.error("relay registration never drained; its slot stays taken")

    def close(self) -> tuple[CaptureResult, ...]:
        """Deregister current listeners, leaving every spool for recovery."""
        with self._lock:
            self._closed = True
            identities = tuple(self._registrations)
        results = []
        for step_uid, sandbox in identities:
            with contextlib.suppress(RegistrationError):
                results.append(self.deregister(step_uid=step_uid, sandbox=sandbox))
        return tuple(results)
