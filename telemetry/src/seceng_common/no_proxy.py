"""Honour CIDR entries of ``NO_PROXY`` for the worker's own VMP requests.

urllib matches ``NO_PROXY`` by host suffix only, so a VMP address inside a
``juju-no-proxy`` CIDR range is still sent to the forward proxy, together with
the worker credential. Hostnames are never resolved here.
"""

from __future__ import annotations

import ipaddress
import urllib.parse
import urllib.request
from typing import Any


def exempt_by_cidr(url: str) -> bool:
    """Whether ``url``'s host is an IP literal inside a CIDR entry of ``NO_PROXY``."""
    host = urllib.parse.urlsplit(url).hostname
    if host is None:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    for entry in urllib.request.getproxies_environment().get("no", "").split(","):
        entry = entry.strip()
        if "/" not in entry:
            continue
        try:
            if address in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def opener_for(url: str, *handlers: Any) -> urllib.request.OpenerDirector:
    """Build an opener that bypasses an environment proxy for a CIDR-exempt host."""
    if exempt_by_cidr(url):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), *handlers)
    return urllib.request.build_opener(*handlers)
