"""Best-effort, atomic worker health snapshots for the local charm."""

from __future__ import annotations

import json
import logging
import math
import os
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from seceng_common.names import name_or_other

logger = logging.getLogger(__name__)

STEP_OUTCOMES = frozenset({"success", "failure", "needs_human_input", "cancelled", "unknown"})
#: Queues whose poller records Temporal refused to show; in the health file only.
UNCHECKED_POLLS = "unchecked_polls"
_MAX_BYTES = 16384
_MAX_NAMES = 32


def _names(values: Iterable[Any], what: str) -> list[str]:
    if not isinstance(values, list) or len(values) > _MAX_NAMES:
        raise ValueError(what)
    return list(dict.fromkeys(name_or_other(value) for value in values))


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
    update_interval_seconds: int | None = None,
    in_flight: int | None = None,
    activity_slots: int | None = None,
) -> bool:
    """Publish a content-free snapshot; failure never propagates to the worker.

    The parent directory must already exist and be controlled by the worker or
    its charm. Readers see a complete old or new file, never a partial write.
    ``unchecked_polls`` names the queues whose polls Temporal refused to show.
    A queue, dependency or error class the shared name grammar refuses is
    written as ``Other``, so one odd name never stops the file updating.
    ``update_interval_seconds`` tells the charm how often to expect a write: it
    reads the file as stale after three intervals. ``in_flight`` counts the
    activities running now, which a charm shows while the worker drains.
    ``activity_slots`` is how many activities the worker runs at once: with
    every slot in use it does not poll, and the charm reads it as busy.
    """
    try:
        _write_health_file(
            path,
            preflight_ok=preflight_ok,
            dependencies=dependencies,
            last_polls=last_polls,
            last_step_outcome=last_step_outcome,
            last_error_class=last_error_class,
            task_queues=task_queues,
            unchecked_polls=unchecked_polls,
            update_interval_seconds=update_interval_seconds,
            in_flight=in_flight,
            activity_slots=activity_slots,
        )
        return True
    except Exception:
        return False


def _write_health_file(
    path: Path,
    *,
    preflight_ok: bool,
    dependencies: dict[str, bool],
    last_polls: dict[str, datetime | None] | None,
    last_step_outcome: str | None,
    last_error_class: str | None,
    task_queues: list[str] | None,
    unchecked_polls: list[str] | None,
    update_interval_seconds: int | None = None,
    in_flight: int | None = None,
    activity_slots: int | None = None,
) -> None:
    temp_path: str | None = None
    try:
        if type(preflight_ok) is not bool or not isinstance(dependencies, dict):
            raise ValueError("invalid preflight")
        if len(dependencies) > _MAX_NAMES:
            raise ValueError("invalid dependencies")
        checks: dict[str, bool] = {}
        for name, value in dependencies.items():
            if type(value) is not bool:
                raise ValueError("invalid dependencies")
            key = name_or_other(name)
            checks[key] = checks.get(key, True) and value
        if last_step_outcome is not None and last_step_outcome not in STEP_OUTCOMES:
            raise ValueError("invalid step outcome")
        if last_error_class is not None:
            last_error_class = name_or_other(last_error_class)
        if last_polls is not None and not isinstance(last_polls, dict):
            raise ValueError("invalid polls")
        if len(last_polls or {}) > _MAX_NAMES:
            raise ValueError("too many queues")
        moments: dict[str, datetime | None] = {}
        for name, moment in (last_polls or {}).items():
            if moment is not None and (
                not isinstance(moment, datetime)
                or moment.tzinfo is None
                or moment.utcoffset() is None
            ):
                raise ValueError("invalid poll timestamp")
            queue = name_or_other(name)
            if queue in moments:
                # Queues that share the name Other keep the older poll: never claim progress.
                earlier = moments[queue]
                moment = None if earlier is None or moment is None else min(earlier, moment)
            moments[queue] = moment
        polls = {
            queue: None if value is None else value.astimezone(UTC).isoformat()
            for queue, value in moments.items()
        }
        report: dict[str, Any] = {
            "schema_version": "vmp.worker-health.v1",
            "updated_at": datetime.now(UTC).isoformat(),
            "preflight_ok": preflight_ok,
            "dependencies": checks,
            "last_polls": polls,
            "last_step_outcome": last_step_outcome,
            "last_error_class": last_error_class,
        }
        if task_queues is not None:
            report["task_queues"] = _names(task_queues, "invalid queues")
        if unchecked_polls is not None:
            report[UNCHECKED_POLLS] = sorted(_names(unchecked_polls, "invalid unchecked queues"))
        if in_flight is not None:
            if type(in_flight) is not int or not 0 <= in_flight <= 2**31 - 1:
                raise ValueError("invalid in-flight count")
            report["in_flight"] = in_flight
        if activity_slots is not None:
            if type(activity_slots) is not int or not 1 <= activity_slots <= 2**31 - 1:
                raise ValueError("invalid activity slots")
            report["activity_slots"] = activity_slots
        if update_interval_seconds is not None:
            if (
                type(update_interval_seconds) is not int
                or not 1 <= update_interval_seconds <= 86400
            ):
                raise ValueError("invalid update interval")
            report["update_interval_seconds"] = update_interval_seconds
        encoded = json.dumps(report, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > _MAX_BYTES:
            raise ValueError("health report too large")
        fd, temp_path = tempfile.mkstemp(prefix=".worker-health-", dir=path.parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
        os.replace(temp_path, path)
        temp_path = None
    finally:
        if temp_path is not None:
            with suppress(OSError):
                os.unlink(temp_path)


class LocalHealthReporter:
    """Refresh a local status file without blocking a worker or requiring VMP.

    A write that starts failing is logged once with its error class, and its
    recovery once, so a file the charm reads as stale has a cause in the logs.
    """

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
        self._failing = False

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
            _write_health_file(
                self._path,
                preflight_ok=report["preflight_ok"],
                dependencies=report["dependencies"],
                last_polls=polls,
                last_step_outcome=report.get("last_step_outcome"),
                last_error_class=report.get("last_error_class"),
                task_queues=report.get("task_queues"),
                unchecked_polls=report.get(UNCHECKED_POLLS),
                update_interval_seconds=min(86400, math.ceil(self._interval)),
                in_flight=report.get("in_flight"),
                activity_slots=report.get("activity_slots"),
            )
        except Exception as exc:
            if not self._failing:
                self._failing = True
                logger.warning(
                    "Worker health file is not being updated",
                    extra={"error.class": type(exc).__name__},
                )
            return False
        else:
            if self._failing:
                self._failing = False
                logger.info("Worker health file is being updated again")
            return True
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
