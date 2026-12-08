"""Best-effort worker heartbeats independent of the worker's task loop."""

from __future__ import annotations

import json
import math
import threading
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from seceng_common.export_metrics import exports
from seceng_common.health import UNCHECKED_POLLS
from seceng_common.no_proxy import opener_for


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        # Never forward the worker credential to a different URL.
        return None


class HeartbeatReporter:
    """Send bounded, best-effort heartbeats on a dedicated daemon thread.

    The snapshot callback must return content-free fields accepted by the VMP API.
    Unchecked polls are for the local health file and are not sent: the VMP API's
    heartbeat has no such field, and there the queue simply reports no poll.
    Failures are counted and do not propagate into the worker's main loop.
    """

    def __init__(
        self,
        endpoint: str,
        token: str,
        snapshot: Callable[[], dict[str, Any]],
        *,
        interval_seconds: float = 60,
        timeout_seconds: float = 5,
        max_body_bytes: int = 16384,
        failure_threshold: int = 3,
    ) -> None:
        url = urlsplit(endpoint)
        if (
            url.scheme not in {"http", "https"}
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or url.path != "/api/v1/workers/heartbeat"
            or url.query
            or url.fragment
        ):
            raise ValueError("invalid heartbeat endpoint")
        if not token or not token.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in token):
            raise ValueError("invalid heartbeat credential")
        if (
            not math.isfinite(interval_seconds)
            or interval_seconds <= 0
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
            or type(max_body_bytes) is not int
            or max_body_bytes <= 0
            or type(failure_threshold) is not int
            or failure_threshold <= 0
        ):
            raise ValueError("invalid heartbeat limits")
        self._endpoint = endpoint
        self._token = token
        self._snapshot = snapshot
        self._interval = interval_seconds
        self._timeout = timeout_seconds
        self._max_body_bytes = max_body_bytes
        self._opener = opener_for(endpoint, _NoRedirect())
        self._failure_threshold = failure_threshold
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._sent = 0
        self._dropped = 0
        self._consecutive_failures = 0
        exports.observe("heartbeat", 0, 0)

    def send_once(self) -> bool:
        """Try one report; no error or credential reaches the caller's logs."""
        try:
            body = self._snapshot()
            if not isinstance(body, dict):
                raise ValueError("invalid heartbeat snapshot")
            body = {key: value for key, value in body.items() if key != UNCHECKED_POLLS}
            payload = json.dumps(body, allow_nan=False, separators=(",", ":")).encode()
            if len(payload) > self._max_body_bytes:
                raise ValueError("heartbeat too large")
            request = Request(
                self._endpoint,
                data=payload,
                headers={
                    "Authorization": f"Bearer {self._token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    raise ValueError("heartbeat failed")
                # VMP sends this receipt only after committing its database
                # transaction; an arbitrary 2xx page is not proof of a write.
                receipt = response.read(4097)
                if len(receipt) > 4096 or json.loads(receipt) != {"status": "accepted"}:
                    raise ValueError("heartbeat was not acknowledged")
        except Exception:
            with self._lock:
                self._dropped += 1
                self._consecutive_failures += 1
            exports.observe("heartbeat", 0, 1)
            return False
        with self._lock:
            self._sent += 1
            self._consecutive_failures = 0
        exports.observe("heartbeat", 1, 0)
        return True

    def start(self) -> None:
        """Start once; the first heartbeat is sent immediately."""
        with self._lock:
            if self._thread is not None or self._stopping.is_set():
                return
            self._thread = threading.Thread(target=self._run, name="worker-heartbeat", daemon=True)
            self._thread.start()

    def _run(self) -> None:
        while not self._stopping.is_set():
            self.send_once()
            self._stopping.wait(self._interval)

    def stop(self, timeout: float) -> bool:
        """Request shutdown and report whether the sending thread stopped."""
        self._stopping.set()
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(max(0.0, timeout))
        return not thread.is_alive()

    def reachable(self) -> bool | None:
        """Whether VMP acknowledges heartbeats; None until that is known.

        A single dropped heartbeat does not mark VMP unreachable, and nothing
        is claimed before the first acknowledged report.
        """
        with self._lock:
            if self._consecutive_failures >= self._failure_threshold:
                return False
            return True if self._sent else None

    def counts(self) -> tuple[int, int]:
        """Return sent and dropped counts for operational metrics."""
        with self._lock:
            return self._sent, self._dropped
