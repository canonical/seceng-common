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

    def observe(self, exporter: Exporter, sent: int, dropped: int) -> None:
        with self._lock:
            first = exporter not in self._counts
            totals = self._counts.setdefault(exporter, [0, 0])
            for index, value in enumerate((sent, dropped)):
                totals[index] += value
                if self._sink and (value or first):
                    self._publish(exporter, bool(index), value)

    def attach(self, sink: Sink) -> None:
        """The process installs its metrics endpoint independently of exporter startup."""
        with self._lock:
            if sink is self._sink:
                return
            self._sink = sink
            for exporter, (sent, dropped) in self._counts.items():
                self._publish(exporter, False, sent)
                self._publish(exporter, True, dropped)

    def _publish(self, exporter: Exporter, dropped: bool, value: int) -> None:
        try:
            if self._sink:
                self._sink(exporter, dropped, value)
        except Exception:
            pass  # A metrics backend must never turn a delivered item into a failure.

    def snapshot(self) -> dict[Exporter, tuple[int, int]]:
        with self._lock:
            return {name: (values[0], values[1]) for name, values in self._counts.items()}


exports = ExportCounts()
