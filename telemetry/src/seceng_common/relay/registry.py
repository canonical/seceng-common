"""Bounded per-sandbox relay registrations for a future local control service.

This registry does not authenticate callers or provide a control socket. The
service using it must authenticate the worker, protect the spool root's
ancestors and establish the worker's ownership of every registration.
"""

from __future__ import annotations

import contextlib
import errno
import os
import re
import stat
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path

import httpx

from seceng_common.relay.async_spool import AsyncRelaySpool
from seceng_common.relay.capture import CaptureResult, RelayCapture
from seceng_common.relay.http import SpanFactory, model_relay
from seceng_common.relay.metrics import RelayMetrics
from seceng_common.relay.spool import RelaySpool
from seceng_common.scrubber import Scrubber

_SANDBOX = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_ATTRIBUTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,99}\Z")
_TRACEPARENT = re.compile(r"00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-[0-9a-f]{2}\Z")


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

    def close(self, timeout: float) -> bool:
        return False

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
    recovery. Callers must not merge a spool unless deregistration reports both
    drained and usable. The control plane and spool retention are separate work.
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
        self._lock = threading.RLock()
        self._closed = False
        self._registrations: dict[tuple[str, str], _Registration] = {}
        self._retiring: set[tuple[str, str]] = set()

    @staticmethod
    def _private_dir(fd: int) -> bool:
        info = os.fstat(fd)
        return (
            stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077
        )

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
                or (
                    parent_span_id is not None
                    and (
                        not isinstance(parent_span_id, str)
                        or re.fullmatch(r"[0-9a-f]{16}", parent_span_id) is None
                        or parent_span_id == "0000000000000000"
                    )
                )
            ):
                raise ValueError
        except (ValueError, TypeError):
            raise RegistrationError("invalid relay registration identity") from None
        identity = (step_uid, sandbox)
        parent = (
            traceparent
            if isinstance(traceparent, str) and _TRACEPARENT.fullmatch(traceparent)
            else None
        )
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
                    sink = self._spool_sink(spool_path)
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
                    )
                    span_factory = None
                    if self._span_builder is not None and parent is not None:
                        with contextlib.suppress(Exception):
                            span_factory = self._span_builder(step_uid, parent)
                    listener = model_relay(
                        api_key=self._api_key,
                        transport=self._transport,
                        observer_factory=capture,
                        observer_drain_timeout=self._drain_timeout,
                        span_factory=span_factory,
                        metrics=self.metrics,
                    )
                    socket = listener.__enter__()
                except BaseException:
                    sink.close(self._drain_timeout)
                    raise
            except (OSError, ValueError) as exc:
                raise RegistrationError("cannot create relay registration") from exc
            self._registrations[identity] = _Registration(listener, capture)
            return socket

    def _spool_sink(self, path: Path) -> AsyncRelaySpool:
        spool = RelaySpool(
            path,
            Scrubber([self._api_key]),
            max_record_bytes=self._limits.max_record_bytes,
            max_total_bytes=256 * 1024 * 1024,
        )
        try:
            return AsyncRelaySpool(
                spool,
                queue_size=self._limits.queue_size,
                max_record_bytes=self._limits.max_record_bytes,
            )
        except Exception:
            spool.close()
            return _UnavailableSpool()

    def deregister(self, *, step_uid: str, sandbox: str) -> CaptureResult:
        """Stop a listener and drain its spool; retain the file for the worker."""
        with self._lock:
            entry = self._registrations.pop((step_uid, sandbox), None)
            if entry is None:
                raise RegistrationError("relay registration is not active")
            try:
                entry.listener.__exit__(None, None, None)
            finally:
                result = entry.capture.close(self._drain_timeout)
            if not result.drained or not entry.capture.spool_finished:
                identity = (step_uid, sandbox)
                self._retiring.add(identity)
                threading.Thread(target=self._drain, args=(identity, entry), daemon=True).start()
            return result

    def _drain(self, identity: tuple[str, str], entry: _Registration) -> None:
        while not entry.capture.close(1).drained:
            time.sleep(0.1)
        with self._lock:
            self._retiring.discard(identity)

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
