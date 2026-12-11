"""Bounded local client for the relay control protocol."""

from __future__ import annotations

import json
import math
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from seceng_common.json_codec import loads
from seceng_common.relay.capture import CaptureResult

_LIMIT = 8192
_CAPABILITY = re.compile(r"[A-Za-z0-9_-]{43}\Z")
# ``RelayRegistration.socket`` names the listener path, shadowing the module there.
_Connection = socket.socket


class RelayClientError(Exception):
    """A control request failed without exposing its content."""


@dataclass(frozen=True)
class RelayRegistration:
    """A socket and private capability for exactly one sandbox.

    ``lease`` is the register connection, held open for the registration's
    life: if this process dies, the kernel closes it and the relay reclaims
    the registration. :meth:`RelayClient.deregister` closes it.
    """

    socket: Path
    capability: str = field(repr=False)
    lease: _Connection | None = field(default=None, repr=False, compare=False)


class RelayClient:
    """Send one bounded request per connection; never retry uncertain requests.

    ``timeout`` bounds each request. ``deregister_timeout``, if given, bounds
    deregistration instead, which waits while the relay finishes the
    sandbox's records and drains its spool: set it above the relay's drain
    timeout.
    """

    def __init__(
        self, path: Path, *, timeout: float, deregister_timeout: float | None = None
    ) -> None:
        deregister_timeout = timeout if deregister_timeout is None else deregister_timeout
        if any(
            type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 300
            for value in (timeout, deregister_timeout)
        ):
            raise ValueError("invalid relay control timeout")
        self._path = path
        self._timeout = timeout
        self._deregister_timeout = deregister_timeout

    def _request(self, value: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
        return self._send(value, hold=False, timeout=timeout)[0]

    def _send(
        self, value: dict[str, Any], *, hold: bool, timeout: float | None = None
    ) -> tuple[dict[str, Any], socket.socket | None]:
        """Send one request; with ``hold``, return its still open connection too."""
        connection: socket.socket | None = None
        try:
            wire = json.dumps(value, separators=(",", ":"), allow_nan=False).encode() + b"\n"
            if len(wire) > _LIMIT:
                raise ValueError
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.settimeout(self._timeout if timeout is None else timeout)
            connection.connect(str(self._path))
            connection.sendall(wire)
            data = bytearray()
            while b"\n" not in data and len(data) <= _LIMIT:
                chunk = connection.recv(min(1024, _LIMIT + 1 - len(data)))
                if not chunk:
                    raise ValueError
                data.extend(chunk)
            if len(data) > _LIMIT or not data.endswith(b"\n") or data.count(b"\n") != 1:
                raise ValueError
            result = loads(bytes(data))
            if not isinstance(result, dict) or result.get("ok") is not True:
                raise ValueError
            held, connection = (connection, None) if hold else (None, connection)
            return result, held
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            raise RelayClientError("relay control request failed") from None
        finally:
            if connection is not None:
                connection.close()

    def check_ready(self) -> None:
        """Require the capture capabilities needed for loss accounting."""
        if self._request({"op": "capabilities"}) != {"ok": True, "features": ["sink_rejections"]}:
            raise RelayClientError("relay capture capabilities are unavailable")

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
    ) -> RelayRegistration:
        """Register a unique sandbox and hold its lease until :meth:`deregister`.

        A lost reply is never retried: the relay reclaims that registration
        when this call closes the connection.
        """
        request = {
            "op": "register",
            "step_uid": step_uid,
            "sandbox": sandbox,
            "role": role,
            "conversation": conversation,
            "key_name": key_name,
            "attempt": attempt,
            "traceparent": traceparent,
        }
        if parent_span_id is not None:
            request["parent_span_id"] = parent_span_id
        response, lease = self._send(request, hold=True)
        assert lease is not None
        path, capability = response.get("socket"), response.get("capability")
        try:
            path_bytes = len(path.encode()) if isinstance(path, str) else 0
        except UnicodeEncodeError:
            path_bytes = -1
        if (
            set(response) != {"ok", "socket", "capability"}
            or not isinstance(path, str)
            or not Path(path).is_absolute()
            or not 0 <= path_bytes <= 86
            or not isinstance(capability, str)
            or not _CAPABILITY.fullmatch(capability)
        ):
            # Closing the lease makes the relay reclaim what it registered.
            lease.close()
            raise RelayClientError("invalid relay control response")
        return RelayRegistration(Path(path), capability, lease)

    def deregister(self, registration: RelayRegistration) -> CaptureResult:
        """Close one listener and return whether its retained spool can be merged."""
        request: dict[str, Any] = {"op": "deregister", "capability": registration.capability}
        try:
            response = self._request(request, timeout=self._deregister_timeout)
        finally:
            # After the reply, or after a failure: either way the lease is over,
            # and a registration still active is reclaimed by the relay.
            if registration.lease is not None:
                registration.lease.close()
        names = {
            "observed",
            "dropped",
            "spool_dropped",
            "drained",
            "spool_usable",
            "sink_rejections",
        }
        if (
            set(response) != names | {"ok"}
            or any(
                type(response[name]) is not int or response[name] < 0
                for name in ("observed", "dropped", "spool_dropped")
            )
            or any(type(response[name]) is not bool for name in ("drained", "spool_usable"))
            or (
                response["sink_rejections"] is not None
                and (
                    type(response["sink_rejections"]) is not int or response["sink_rejections"] < 0
                )
            )
        ):
            raise RelayClientError("invalid relay control response")
        return CaptureResult(
            observed=response["observed"],
            dropped=response["dropped"],
            spool_dropped=response["spool_dropped"],
            drained=response["drained"],
            spool_usable=response["spool_usable"],
            sink_rejections=response.get("sink_rejections"),
        )
