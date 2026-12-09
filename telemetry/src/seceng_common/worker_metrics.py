"""The four local fleet gauges on an existing worker metrics listener."""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from seceng_common.names import NAME as _NAME

if TYPE_CHECKING:
    from temporalio.runtime import Runtime

logger = logging.getLogger(__name__)

_VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:+-]{0,199}\Z")
_INFO = "vmp_worker_info"
_READY = "vmp_worker_preflight_ok"
_POLL = "vmp_worker_last_poll_timestamp"
_DEP = "vmp_worker_dependency_ready"
_LABELS = {_INFO: "version", _READY: "queue", _POLL: "queue", _DEP: "dependency"}


def _allowlist(names: Iterable[str]) -> frozenset[str]:
    if isinstance(names, (str, bytes)):
        return frozenset()
    values: set[str] = set()
    for index, name in enumerate(names):
        if index >= 32 or not isinstance(name, str) or not _NAME.fullmatch(name):
            return frozenset()
        values.add(name)
    return frozenset(values)


class WorkerHealthMetrics:
    """Update from the heartbeat snapshot; snapshot keys never define metric labels.

    Provide worker, version and the bounded queue/dependency names from process
    configuration. A service without Temporal queues passes an empty sequence.
    Temporal workers attach to their existing Runtime; other services can append
    prometheus_text() to their existing metrics response. Neither path opens a port.

    ``vmp_worker_preflight_ok`` means what VMP's own series of that name means:
    the preflight passed and every reported dependency is ready.
    """

    def __init__(
        self,
        *,
        worker: str,
        version: str | None,
        queues: Iterable[str],
        dependencies: Iterable[str],
    ) -> None:
        self._worker = worker if isinstance(worker, str) and _NAME.fullmatch(worker) else None
        self._queues = _allowlist(queues)
        self._dependencies = _allowlist(dependencies)
        self._samples: dict[tuple[str, str], int | float] = {}
        if self._worker and isinstance(version, str) and _VERSION.fullmatch(version):
            self._samples[_INFO, version] = 1
        self._lock = threading.Lock()
        self._runtime: Runtime | None = None
        self._gauges: dict[str, Any] = {}
        self._failing = False

    def attach_temporal(self, runtime: Runtime) -> None:
        """Install gauges once on this runtime and replay already observed samples."""
        with self._lock:
            if self._runtime is runtime:
                return
            try:
                self._gauges = {
                    name: runtime.metric_meter.create_gauge_float(name) for name in _LABELS
                }
                self._runtime = runtime
                for (name, label), value in self._samples.items():
                    self._set(name, label, value)
            except Exception:
                self._gauges = {}
                self._runtime = None

    def _set(self, name: str, label: str, value: int | float) -> None:
        self._samples[name, label] = value
        if gauge := self._gauges.get(name):
            gauge.set(float(value), {"worker": self._worker, _LABELS[name]: label})

    def observe(self, snapshot: Mapping[str, Any]) -> None:
        """Omit unavailable facts. A last poll advances only on an actual aware timestamp."""
        if not self._worker:
            return
        try:
            if snapshot.get("worker", self._worker) != self._worker:
                return
            with self._lock:
                preflight, polls = snapshot.get("preflight_ok"), snapshot.get("last_polls")
                deps = snapshot.get("dependencies")
                if type(preflight) is bool and isinstance(deps, Mapping):
                    preflight = preflight and all(value is True for value in deps.values())
                queues = snapshot.get("task_queues", self._queues)
                if not isinstance(queues, (list, tuple, set, frozenset)) or len(queues) > 32:
                    return
                if not self._queues and not queues and type(preflight) is bool:
                    self._set(_READY, "", int(preflight))
                for queue in self._queues:
                    if queue not in queues:
                        continue
                    if type(preflight) is bool:
                        self._set(_READY, queue, int(preflight))
                    timestamp = polls.get(queue) if isinstance(polls, Mapping) else None
                    try:
                        if isinstance(timestamp, str) and len(timestamp) <= 64:
                            timestamp = datetime.fromisoformat(timestamp)
                        if isinstance(timestamp, datetime) and timestamp.utcoffset() is not None:
                            seconds = timestamp.timestamp()
                            if 0 < seconds <= datetime.now(
                                UTC
                            ).timestamp() + 30 and seconds >= self._samples.get((_POLL, queue), 0):
                                self._set(_POLL, queue, seconds)
                    except (ValueError, OSError, OverflowError):
                        continue
                if isinstance(deps, Mapping):
                    for dep in self._dependencies:
                        if type(value := deps.get(dep)) is bool:
                            self._set(_DEP, dep, int(value))
        except Exception as exc:
            # A failed meter or invalid report must not fail health reporting or a step.
            if not self._failing:
                self._failing = True
                logger.warning(
                    "Worker health metrics could not be updated",
                    extra={"error.class": type(exc).__name__},
                )
            return
        self._failing = False

    def prometheus_text(self) -> str:
        """Return only known samples with their fixed names and two allowlisted labels."""
        with self._lock:
            lines = []
            for name, label_key in _LABELS.items():
                samples = sorted(
                    (label, n) for (metric, label), n in self._samples.items() if metric == name
                )
                if samples:
                    lines.append(f"# TYPE {name} gauge\n")
                for label, value in samples:
                    lines.append(
                        f'{name}{{worker="{self._worker}",{label_key}="{label}"}} {value}\n'
                    )
            return "".join(lines)
