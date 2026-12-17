"""Local, capability-protected control protocol for relay registrations.

The relay service (:mod:`seceng_common.relay.service`) serves it on a private
Unix socket. Each connection carries one JSON request line and its reply. The
``registrations`` op counts the sandboxes registered now, which the charm
reads before restarting the relay (see ``README.md``, "Relay restart policy").
The ``load`` op counts what the host budget shed or degraded: calls recorded
briefly for want of a parse slot, bodies past their deadline, bodies over a
listener's share, and streams whose content stopped being recorded at the byte
budget. A
``register`` connection then stays open as the registration's lease: when the
worker closes it, or dies and the kernel closes it, a registration that was not
deregistered is reclaimed, so its listener, threads and spool lock are freed
and the spool is kept for recovery.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import logging
import os
import secrets
import socket
import socketserver
import stat
import struct
import sys
import threading
from pathlib import Path
from typing import Any, cast

from seceng_common.json_codec import loads
from seceng_common.names import error_class_name
from seceng_common.relay.errors import RelayError
from seceng_common.relay.fs import private_directory, private_file
from seceng_common.relay.registry import RegistrationError, RelayRegistry

logger = logging.getLogger(__name__)

_MAX_MESSAGE_BYTES = 8192
_SOCKET_TIMEOUT = 5.0
_Request = socket.socket | tuple[bytes, socket.socket]


class ControlError(Exception):
    """The local relay control service cannot start safely."""


def _peer_uid(connection: socket.socket) -> int:
    """The user of the process at the other end, as the kernel reports it."""
    peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", peer)
    return cast(int, uid)


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    block_on_close = False

    def __init__(
        self, path: Path, registry: RelayRegistry, allowed_uid: int, max_connections: int
    ) -> None:
        self.registry = registry
        # The worker, and the relay's own user, whose readiness check connects as it.
        # The socket's 0700 directory and 0600 mode let only that user and root in.
        self.allowed_uids = frozenset({allowed_uid, os.geteuid()})
        self.slots = threading.BoundedSemaphore(max_connections)
        self.ownership: dict[str, tuple[str, str]] = {}
        self.ownership_lock = threading.RLock()
        self.leases: set[socket.socket] = set()
        super().__init__(str(path), _Handler)

    def process_request(self, request: _Request, client_address: Any) -> None:
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request: _Request, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request: _Request, client_address: Any) -> None:
        # Never print control payloads or exception details into operational logs.
        error = sys.exc_info()[1]
        logger.warning(
            "relay control: request handler failed",
            extra={"error.class": error_class_name(error)} if error is not None else {},
        )


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = cast(_Server, self.server)
        connection = cast(socket.socket, self.request)
        if _peer_uid(connection) not in server.allowed_uids:
            logger.warning("relay control: peer refused")
            return
        connection.settimeout(_SOCKET_TIMEOUT)
        data = bytearray()
        try:
            while b"\n" not in data and len(data) <= _MAX_MESSAGE_BYTES:
                chunk = connection.recv(min(1024, _MAX_MESSAGE_BYTES + 1 - len(data)))
                if not chunk:
                    logger.warning("relay control: request refused")
                    return
                data.extend(chunk)
            if len(data) > _MAX_MESSAGE_BYTES or not data.endswith(b"\n") or data.count(b"\n") != 1:
                logger.warning("relay control: request refused")
                return
            request = loads(bytes(data))
            if not isinstance(request, dict):
                logger.warning("relay control: request refused")
                return
            response, lease = self._dispatch(server, request)
            try:
                connection.sendall(json.dumps(response, separators=(",", ":")).encode() + b"\n")
            except OSError:
                if lease is not None:
                    self._release(server, lease)
                raise
        except (OSError, ValueError, TypeError, RecursionError, OverflowError) as exc:
            logger.warning(
                "relay control: request refused", extra={"error.class": error_class_name(exc)}
            )
            return
        if lease is not None:
            self._hold(server, connection, lease)

    @staticmethod
    def _hold(server: _Server, connection: socket.socket, token: str) -> None:
        """Wait for the worker to close its register connection, then end the lease."""
        with server.ownership_lock:
            server.leases.add(connection)
        try:
            connection.settimeout(None)
            # The worker sends nothing more: end of file, or any byte, ends the lease.
            with contextlib.suppress(OSError):
                connection.recv(1)
        finally:
            with server.ownership_lock:
                server.leases.discard(connection)
        if _Handler._release(server, token):
            logger.warning("relay registration reclaimed: its worker connection closed")

    @staticmethod
    def _release(server: _Server, token: str) -> bool:
        """Deregister a registration its worker abandoned; false if it was deregistered."""
        with server.ownership_lock:
            identity = server.ownership.pop(token, None)
        if identity is None:
            return False
        with contextlib.suppress(RegistrationError):
            server.registry.deregister(step_uid=identity[0], sandbox=identity[1])
        return True

    def _dispatch(
        self, server: _Server, request: dict[str, Any]
    ) -> tuple[dict[str, Any], str | None]:
        if request == {"op": "metrics"}:
            return {"ok": True, **server.registry.metrics.snapshot()}, None
        if request == {"op": "export_diagnostics"}:
            from seceng_common.export_metrics import exports
            from seceng_common.operational_logging import log_field_drops

            totals = exports.snapshot()
            return {
                "ok": True,
                "otlp": totals.get("otlp"),
                "heartbeat": totals.get("heartbeat"),
                "log_fields_dropped": log_field_drops.count("seceng-relay"),
            }, None
        if request == {"op": "load"}:
            return {"ok": True, **server.registry.load()}, None
        if request == {"op": "registrations"}:
            # The charm holds a relay restart while any sandbox is registered.
            return {"ok": True, "active": server.registry.active}, None
        if request == {"op": "capabilities"}:
            return {"ok": True, "features": ["sink_rejections"]}, None
        if request.get("op") == "register" and set(request) - {"traceparent", "parent_span_id"} == {
            "op",
            "step_uid",
            "sandbox",
            "role",
            "conversation",
            "key_name",
            "attempt",
        }:
            try:
                path = server.registry.register(
                    step_uid=request["step_uid"],
                    sandbox=request["sandbox"],
                    role=request["role"],
                    conversation=request["conversation"],
                    key_name=request["key_name"],
                    attempt=request["attempt"],
                    traceparent=request.get("traceparent"),
                    parent_span_id=request.get("parent_span_id"),
                )
            except (RegistrationError, RelayError, OSError) as exc:
                logger.warning(
                    "relay registration refused", extra={"error.class": error_class_name(exc)}
                )
                return {"ok": False, "error": "registration refused"}, None
            token = secrets.token_urlsafe(32)
            with server.ownership_lock:
                server.ownership[token] = (request["step_uid"], request["sandbox"])
            return {"ok": True, "socket": str(path), "capability": token}, token
        if request.get("op") == "deregister" and set(request) == {"op", "capability"}:
            token = request["capability"]
            if not isinstance(token, str) or len(token) > 128:
                return {"ok": False, "error": "registration refused"}, None
            with server.ownership_lock:
                identity = server.ownership.pop(token, None)
            if identity is None:
                return {"ok": False, "error": "registration refused"}, None
            try:
                result = server.registry.deregister(step_uid=identity[0], sandbox=identity[1])
            except (RegistrationError, OSError) as exc:
                logger.warning(
                    "relay deregistration failed", extra={"error.class": error_class_name(exc)}
                )
                return {"ok": False, "error": "deregistration failed"}, None
            response: dict[str, Any] = {
                "ok": True,
                "observed": result.observed,
                "dropped": result.dropped,
                "spool_dropped": result.spool_dropped,
                "drained": result.drained,
                "spool_usable": result.spool_usable,
                "sink_rejections": result.sink_rejections,
            }
            return response, None
        return {"ok": False, "error": "invalid request"}, None


class ControlServer:
    """Serve one-request JSON messages on a private local Unix socket.

    Only ``allowed_uid`` and the relay's own user may use it: a relay that runs
    as its own user, for a root worker, still reads its own readiness.
    """

    def __init__(
        self, path: Path, registry: RelayRegistry, *, allowed_uid: int, max_connections: int
    ) -> None:
        if type(allowed_uid) is not int or allowed_uid < 0:
            raise ValueError("invalid control peer UID")
        if type(max_connections) is not int or max_connections <= 0:
            raise ValueError("invalid control connection limit")
        self._path = path
        self._registry = registry
        self._allowed_uid = allowed_uid
        self._max_connections = max_connections
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self._socket_id: tuple[int, int] | None = None
        self._lock_fd: int | None = None

    def _acquire_lock(self) -> None:
        lock = self._path.with_name(self._path.name + ".lock")
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            if not private_file(info):
                raise ControlError("unsafe control lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            current = lock.lstat()
            if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                raise ControlError("unsafe control lock")
        except BaseException:
            os.close(fd)
            raise
        self._lock_fd = fd

    def _remove_stale_socket(self) -> None:
        try:
            info = self._path.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
            raise ControlError("cannot bind control socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.5)
            result = probe.connect_ex(str(self._path))
        if result != errno.ECONNREFUSED:
            raise ControlError("control socket is in use")
        current = self._path.lstat()
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise ControlError("control socket changed")
        self._path.unlink()

    def start(self) -> None:
        """Bind a new socket inside an existing private service-owned directory."""
        if self._server is not None:
            raise ControlError("control service already started")
        server: _Server | None = None
        try:
            fd = os.open(self._path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                if not private_directory(os.fstat(fd)):
                    raise ControlError("unsafe control directory")
            finally:
                os.close(fd)
            self._acquire_lock()
            self._remove_stale_socket()
            server = _Server(self._path, self._registry, self._allowed_uid, self._max_connections)
            info = self._path.lstat()
            self._socket_id = (info.st_dev, info.st_ino)
            os.chmod(self._path, 0o600, follow_symlinks=False)
        except (OSError, ControlError) as exc:
            if server is not None:
                server.server_close()
                with contextlib.suppress(FileNotFoundError):
                    info = self._path.lstat()
                    if (
                        stat.S_ISSOCK(info.st_mode)
                        and (info.st_dev, info.st_ino) == self._socket_id
                    ):
                        self._path.unlink()
            if self._lock_fd is not None:
                os.close(self._lock_fd)
                self._lock_fd = None
            if isinstance(exc, ControlError):
                raise
            raise ControlError("cannot bind control socket") from exc
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever, name="relay-control", daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        """Stop the control service and listeners, retaining spools for recovery."""
        server, self._server = self._server, None
        if server is None:
            return
        try:
            server.shutdown()
            server.server_close()
            if self._thread is not None:
                self._thread.join()
            # Shutdown is not abandonment: end the leases without reclaiming.
            with server.ownership_lock:
                server.ownership.clear()
                leases = tuple(server.leases)
            self._registry.close()
            for lease in leases:
                with contextlib.suppress(OSError):
                    lease.shutdown(socket.SHUT_RDWR)
            try:
                info = self._path.lstat()
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self._socket_id:
                    self._path.unlink()
            except FileNotFoundError:
                pass
        finally:
            if self._lock_fd is not None:
                os.close(self._lock_fd)
                self._lock_fd = None
