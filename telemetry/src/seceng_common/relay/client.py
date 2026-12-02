"""Bounded local client for the experimental relay control protocol."""

from __future__ import annotations

import json
import math
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from seceng_common.relay.capture import CaptureResult
from seceng_common.relay.sse import _constant, _unique_object

_LIMIT = 8192
_CAPABILITY = re.compile(r"[A-Za-z0-9_-]{43}\Z")


class RelayClientError(Exception):
    """A control request failed without exposing its content."""


@dataclass(frozen=True)
class RelayRegistration:
    """A socket and private capability for exactly one sandbox."""

    socket: Path
    capability: str = field(repr=False)
    extended_counts: bool = False


class RelayClient:
    """Send one bounded request per connection; never retry uncertain requests."""

    def __init__(self, path: Path, *, timeout: float) -> None:
        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or not 0 < timeout <= 300
        ):
            raise ValueError("invalid relay control timeout")
        self._path = path
        self._timeout = timeout

    def _request(self, value: dict[str, Any]) -> dict[str, Any]:
        try:
            wire = json.dumps(value, separators=(",", ":"), allow_nan=False).encode() + b"\n"
            if len(wire) > _LIMIT:
                raise ValueError
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self._timeout)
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
            result = json.loads(data, object_pairs_hook=_unique_object, parse_constant=_constant)
            if not isinstance(result, dict) or result.get("ok") is not True:
                raise ValueError
            return result
        except (OSError, ValueError, TypeError, RecursionError, OverflowError):
            raise RelayClientError("relay control request failed") from None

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
        """Register a unique sandbox; a lost reply requires operator recovery."""
        try:
            self.check_ready()
            extended_counts = True
        except RelayClientError:
            # A legacy peer refuses this read-only query. Registration still
            # decides availability and is never retried after an uncertain reply.
            extended_counts = False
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
        response = self._request(request)
        path, capability = response.get("socket"), response.get("capability")
        try:
            path_bytes = len(path.encode()) if isinstance(path, str) else 0
        except UnicodeEncodeError:
            raise RelayClientError("invalid relay control response") from None
        if (
            set(response) != {"ok", "socket", "capability"}
            or not isinstance(path, str)
            or not Path(path).is_absolute()
            or path_bytes > 86
            or not isinstance(capability, str)
            or not _CAPABILITY.fullmatch(capability)
        ):
            raise RelayClientError("invalid relay control response")
        return RelayRegistration(Path(path), capability, extended_counts)

    def deregister(self, registration: RelayRegistration) -> CaptureResult:
        """Close one listener and return whether its retained spool can be merged."""
        request: dict[str, Any] = {"op": "deregister", "capability": registration.capability}
        if registration.extended_counts:
            request["include_sink_rejections"] = True
        response = self._request(request)
        names = {"observed", "dropped", "spool_dropped", "drained", "spool_usable"}
        if registration.extended_counts:
            names.add("sink_rejections")
        if (
            set(response) != names | {"ok"}
            or any(
                type(response[name]) is not int or response[name] < 0
                for name in ("observed", "dropped", "spool_dropped")
            )
            or any(type(response[name]) is not bool for name in ("drained", "spool_usable"))
            or (
                registration.extended_counts
                and response["sink_rejections"] is not None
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
