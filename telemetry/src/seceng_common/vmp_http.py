"""The checks every request a worker sends to VMP with its health credential passes."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler

HEARTBEAT_PATH = "/api/v1/workers/heartbeat"


class NoRedirect(HTTPRedirectHandler):
    """Refuse every redirect: the worker credential is never sent to another URL."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


def checked_endpoint(endpoint: str, path: str = HEARTBEAT_PATH) -> str:
    """The URL for ``path`` on the configured heartbeat endpoint's origin.

    The endpoint must be the heartbeat URL itself, without credentials, query
    or fragment, so a misconfiguration cannot send the token elsewhere.
    """
    url = urlsplit(endpoint)
    if (
        url.scheme not in {"http", "https"}
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.path != HEARTBEAT_PATH
        or url.query
        or url.fragment
    ):
        raise ValueError("invalid heartbeat endpoint")
    return urlunsplit((url.scheme, url.netloc, path, "", ""))


def checked_token(token: str) -> str:
    """A bearer token of printable ASCII without spaces."""
    if (
        not isinstance(token, str)
        or not token
        or not token.isascii()
        or any(ord(c) < 33 or ord(c) == 127 for c in token)
    ):
        raise ValueError("invalid heartbeat credential")
    return token
