"""Record the execution's installed worker and interpreter in its private transcript."""

from __future__ import annotations

import json
import os
import platform
import re
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from seceng_common.scrubber import Scrubber


def worker_runtime(name: str, distribution: str) -> dict[str, Any]:
    """Read deployment metadata at execution start, including an available build SHA."""
    try:
        installed = version(distribution)
    except PackageNotFoundError:
        installed = None
    sha = os.environ.get("VMP_WORKER_GIT_SHA", "").strip()
    return {
        "worker": {
            "name": name,
            "version": installed,
            "git_sha": sha if re.fullmatch(r"[0-9a-fA-F]{7,64}", sha) else None,
        },
        "python_version": platform.python_version(),
    }


def clean_runtime(runtime: dict[str, Any], scrubber: Scrubber) -> dict[str, Any]:
    """Bound and detach the reproducibility fields before writing the private journal."""
    if not isinstance(runtime, dict):
        raise ValueError("invalid transcript runtime metadata")
    try:
        clean = scrubber.value(runtime)
        if not isinstance(clean, dict):
            raise ValueError
        encoded = json.dumps(clean, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if len(encoded.encode()) > 12 * 1024 or json.loads(encoded) != clean:
            raise ValueError
        return clean
    except (TypeError, ValueError, RecursionError, UnicodeError, OverflowError):
        raise ValueError("invalid transcript runtime metadata") from None
