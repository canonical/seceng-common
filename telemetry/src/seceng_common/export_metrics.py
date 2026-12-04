"""Content-free outcomes at the point of export, in the exporter's native units."""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Literal

Exporter = Literal["otlp", "heartbeat", "transcript"]
Sink = Callable[[Exporter, bool, int], None]


class ExportCounts:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: dict[Exporter, list[int]] = {}
        self._sink: Sink | None = None
        self._owner: object | None = None
        self._published: dict[tuple[Exporter, bool], int] = {}

    def observe(self, exporter: Exporter, sent: int, dropped: int) -> None:
        with self._lock:
            totals = self._counts.setdefault(exporter, [0, 0])
            for index, value in enumerate((sent, dropped)):
                totals[index] += value
                self._publish(exporter, bool(index), totals[index])

    def attach(self, sink: Sink, *, owner: object | None = None) -> None:
        """The process installs its metrics endpoint independently of exporter startup."""
        with self._lock:
            meter = sink if owner is None else owner
            if meter is not self._owner:
                self._published.clear()
                self._owner = meter
            self._sink = sink
            for exporter, (sent, dropped) in self._counts.items():
                self._publish(exporter, False, sent)
                self._publish(exporter, True, dropped)

    def _publish(self, exporter: Exporter, dropped: bool, total: int) -> None:
        key = exporter, dropped
        previous = self._published.get(key)
        if self._sink is None or total == previous:
            return
        try:
            self._sink(exporter, dropped, total - (previous or 0))
        except Exception:
            return  # Preserve the delta for the next observation or successful attach.
        self._published[key] = total

    def snapshot(self) -> dict[Exporter, tuple[int, int]]:
        with self._lock:
            return {name: (values[0], values[1]) for name, values in self._counts.items()}


exports = ExportCounts()
