"""Read content-free shared dependency checks using the worker-health credential."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


class DependencyProbe:
    """Read VMP's database and S3 status without forwarding credentials elsewhere."""

    def __init__(self, heartbeat_endpoint: str, token: str) -> None:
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
        self._url = urlunsplit((url.scheme, url.netloc, "/api/v1/workers/dependencies", "", ""))
        self._token = token
        self._opener = build_opener(_NoRedirect())

    def check(self) -> dict[str, bool]:
        """Return false on transport, auth or schema failures; never expose error text."""
        unavailable = {"database": False, "s3": False}
        try:
            request = Request(self._url, headers={"Authorization": f"Bearer {self._token}"})
            with self._opener.open(request, timeout=5) as response:
                raw = response.read(1025)
                if response.status != 200 or len(raw) > 1024:
                    return unavailable
                body = json.loads(raw)
                if (
                    not isinstance(body, dict)
                    or set(body) != {"database", "s3"}
                    or type(body["database"]) is not bool
                    or type(body["s3"]) is not bool
                ):
                    return unavailable
                return {"database": body["database"], "s3": body["s3"]}
        except Exception:
            return unavailable
