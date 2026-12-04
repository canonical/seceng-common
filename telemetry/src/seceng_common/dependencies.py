"""Read content-free shared dependency checks using the worker-health credential."""

from __future__ import annotations

import json
import threading
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request

from seceng_common.no_proxy import opener_for


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


class DependencyProbe:
    """Read VMP's database and S3 status without forwarding credentials elsewhere."""

    def __init__(self, heartbeat_endpoint: str, token: str, *, failure_threshold: int = 3) -> None:
        url = urlsplit(heartbeat_endpoint)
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
        if type(failure_threshold) is not int or failure_threshold <= 0:
            raise ValueError("invalid failure threshold")
        self._url = urlunsplit((url.scheme, url.netloc, "/api/v1/workers/dependencies", "", ""))
        self._token = token
        self._opener = opener_for(self._url, _NoRedirect())
        self._failure_threshold = failure_threshold
        self._lock = threading.Lock()
        self._last: dict[str, bool] | None = None
        self._failures = 0

    def dependencies(self) -> dict[str, bool]:
        """VMP's reported checks, tolerating brief probe outages; empty while unknown.

        VMP's own answer is used as given. Only an unreachable or malformed
        probe is smoothed: the last answer stands until ``failure_threshold``
        consecutive failures, after which both checks read false.
        """
        result = self._read()
        with self._lock:
            if result is not None:
                self._last, self._failures = result, 0
                return dict(result)
            self._failures += 1
            if self._failures >= self._failure_threshold:
                return {"database": False, "s3": False}
            return dict(self._last) if self._last is not None else {}

    def check(self) -> dict[str, bool]:
        """Return false on transport, auth or schema failures; never expose error text."""
        return self._read() or {"database": False, "s3": False}

    def _read(self) -> dict[str, bool] | None:
        try:
            request = Request(self._url, headers={"Authorization": f"Bearer {self._token}"})
            with self._opener.open(request, timeout=5) as response:
                raw = response.read(1025)
                if response.status != 200 or len(raw) > 1024:
                    return None
                body = json.loads(raw)
                if (
                    not isinstance(body, dict)
                    or set(body) != {"database", "s3"}
                    or type(body["database"]) is not bool
                    or type(body["s3"]) is not bool
                ):
                    return None
                return {"database": body["database"], "s3": body["s3"]}
        except Exception:
            return None


def vmp_dependencies(reporter: Any, probe: DependencyProbe | None) -> dict[str, bool]:
    """Readiness facts that need VMP; unconfigured or not-yet-known checks are omitted."""
    result: dict[str, bool] = {}
    if reporter is not None and (reachable := reporter.reachable()) is not None:
        result["vmp_api"] = reachable
    if probe is not None:
        result.update(probe.dependencies())
    return result
