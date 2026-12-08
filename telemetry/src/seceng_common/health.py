"""Best-effort, atomic worker health snapshots for the local charm."""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/+-]{0,99}\Z")
STEP_OUTCOMES = frozenset({"success", "failure", "needs_human_input", "cancelled", "unknown"})
#: Queues whose poller records Temporal refused to show; in the health file only.
UNCHECKED_POLLS = "unchecked_polls"
_MAX_BYTES = 16384


def write_health_file(
    path: Path,
    *,
    preflight_ok: bool,
    dependencies: dict[str, bool],
    last_polls: dict[str, datetime | None] | None = None,
    last_step_outcome: str | None = None,
    last_error_class: str | None = None,
    task_queues: list[str] | None = None,
    unchecked_polls: list[str] | None = None,
) -> bool:
    """Publish a content-free snapshot; failure never propagates to the worker.

    The parent directory must already exist and be controlled by the worker or
    its charm. Readers see a complete old or new file, never a partial write.
    ``unchecked_polls`` names the queues whose polls Temporal refused to show.
    """
    temp_path: str | None = None
    try:
        if type(preflight_ok) is not bool or not isinstance(dependencies, dict):
            raise ValueError("invalid preflight")
        if len(dependencies) > 32 or any(
            not isinstance(name, str) or not _NAME.fullmatch(name) or type(value) is not bool
            for name, value in dependencies.items()
        ):
            raise ValueError("invalid dependencies")
        if last_step_outcome is not None and last_step_outcome not in STEP_OUTCOMES:
            raise ValueError("invalid step outcome")
        if last_error_class is not None and (
            not isinstance(last_error_class, str) or not _NAME.fullmatch(last_error_class)
        ):
            raise ValueError("invalid error class")
        if last_polls is not None and not isinstance(last_polls, dict):
            raise ValueError("invalid polls")
        polls: dict[str, str | None] = {}
        for name, value in (last_polls or {}).items():
            if not isinstance(name, str) or not _NAME.fullmatch(name):
                raise ValueError("invalid queue")
            if value is not None:
                if (
                    not isinstance(value, datetime)
                    or value.tzinfo is None
                    or value.utcoffset() is None
                ):
                    raise ValueError("invalid poll timestamp")
                polls[name] = value.astimezone(UTC).isoformat()
            else:
                polls[name] = None
        if len(polls) > 32:
            raise ValueError("too many queues")
        report: dict[str, Any] = {
            "schema_version": "vmp.worker-health.v1",
            "updated_at": datetime.now(UTC).isoformat(),
            "preflight_ok": preflight_ok,
            "dependencies": dependencies,
            "last_polls": polls,
            "last_step_outcome": last_step_outcome,
            "last_error_class": last_error_class,
        }
        if task_queues is not None:
            if (
                not isinstance(task_queues, list)
                or len(task_queues) > 32
                or not all(isinstance(q, str) and _NAME.fullmatch(q) for q in task_queues)
            ):
                raise ValueError("invalid queues")
            report["task_queues"] = list(task_queues)
        if unchecked_polls is not None:
            if (
                not isinstance(unchecked_polls, list)
                or len(unchecked_polls) > 32
                or not all(isinstance(q, str) and _NAME.fullmatch(q) for q in unchecked_polls)
            ):
                raise ValueError("invalid unchecked queues")
            report[UNCHECKED_POLLS] = sorted(set(unchecked_polls))
        encoded = json.dumps(report, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > _MAX_BYTES:
            raise ValueError("health report too large")
        fd, temp_path = tempfile.mkstemp(prefix=".worker-health-", dir=path.parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
        os.replace(temp_path, path)
        temp_path = None
        return True
    except Exception:
        return False
    finally:
        if temp_path is not None:
            with suppress(OSError):
                os.unlink(temp_path)


class LocalHealthReporter:
    """Refresh a local status file without blocking a worker or requiring VMP."""

    def __init__(
        self, path: Path, snapshot: Callable[[], dict[str, Any]], *, interval_seconds: float = 60
    ) -> None:
        if not path.is_absolute() or not math.isfinite(interval_seconds) or interval_seconds <= 0:
            raise ValueError("invalid local health configuration")
        self._path = path
        self._snapshot = snapshot
        self._interval = interval_seconds
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None

    def write_once(self) -> bool:
        """Write only the documented, validated content-free health fields."""
        # Never wait behind an in-flight snapshot on the worker's path.
        # Ask the background thread for another snapshot before it stops.
        if not self._write_lock.acquire(blocking=False):
            self._pending.set()
            self._wake.set()
            return False
        try:
            report = self._snapshot()
            polls = report.get("last_polls")
            if isinstance(polls, dict):
                polls = {
                    queue: datetime.fromisoformat(value) if isinstance(value, str) else value
                    for queue, value in polls.items()
                }
            return write_health_file(
                self._path,
                preflight_ok=report["preflight_ok"],
                dependencies=report["dependencies"],
                last_polls=polls,
                last_step_outcome=report.get("last_step_outcome"),
                last_error_class=report.get("last_error_class"),
                task_queues=report.get("task_queues"),
                unchecked_polls=report.get(UNCHECKED_POLLS),
            )
        except Exception:
            return False
        finally:
            self._write_lock.release()

    def start(self) -> None:
        """Start once, writing the first snapshot immediately."""
        with self._lock:
            if self._thread is not None or self._stop.is_set():
                return
            self._thread = threading.Thread(target=self._run, name="worker-health", daemon=True)
            self._thread.start()

    def _run(self) -> None:
        while True:
            if self._stop.is_set() and not self._pending.is_set():
                return
            self._wake.clear()
            self._pending.clear()
            self.write_once()
            if self._stop.is_set() and not self._pending.is_set():
                return
            if self._pending.is_set():
                # An overlapping writer may still own the lock.
                time.sleep(0.05)
                continue
            self._wake.wait(self._interval)

    def stop(self, timeout: float) -> bool:
        """Stop the writer, returning False if its bounded join timed out."""
        self._stop.set()
        self._wake.set()
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(max(0.0, timeout))
        return not thread.is_alive()
