"""Content-free outcomes at the point of export, in the exporter's native units."""

from __future__ import annotations

import threading
from collections.abc import Callable, Hashable
from typing import Literal

Exporter = Literal["otlp", "heartbeat", "transcript"]
Sink = Callable[[Exporter, bool, int], None]


class DeltaTotals[K: Hashable]:
    """Totals kept across meter replacements, published to the active meter as deltas.

    A process replaces its metrics meter (a new Temporal runtime, a reinstalled
    handler); the totals survive, and a new meter receives everything it has
    not yet seen. A failed publication is retried on the next change or attach.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._totals: dict[K, int] = {}
        self._published: dict[K, int] = {}
        self._owner: object | None = None
        self._sink: Callable[[K, int], None] | None = None

    def add(self, key: K, count: int) -> None:
        with self._lock:
            self._totals[key] = self._totals.get(key, 0) + count
            self._publish(key)

    def total(self, key: K) -> int | None:
        with self._lock:
            return self._totals.get(key)

    def totals(self) -> dict[K, int]:
        with self._lock:
            return dict(self._totals)

    def attach(self, owner: object, sink: Callable[[K, int], None]) -> None:
        with self._lock:
            if owner is not self._owner:
                self._owner = owner
                self._published.clear()
            self._sink = sink
            for key in self._totals:
                self._publish(key)

    def _publish(self, key: K) -> None:
        if self._sink is None:
            return
        total = self._totals[key]
        previous = self._published.get(key)
        if previous == total:
            return
        try:
            self._sink(key, total - (previous or 0))
        except Exception:
            return  # Preserve the delta for the next observation or successful attach.
        self._published[key] = total


class ExportCounts:
    def __init__(self) -> None:
        self._totals: DeltaTotals[tuple[Exporter, bool]] = DeltaTotals()

    def observe(self, exporter: Exporter, sent: int, dropped: int) -> None:
        self._totals.add((exporter, False), sent)
        self._totals.add((exporter, True), dropped)

    def attach(self, sink: Sink, *, owner: object | None = None) -> None:
        """The process installs its metrics endpoint independently of exporter startup."""
        self._totals.attach(
            sink if owner is None else owner, lambda key, delta: sink(key[0], key[1], delta)
        )

    def snapshot(self) -> dict[Exporter, tuple[int, int]]:
        totals = self._totals.totals()
        names = dict.fromkeys(exporter for exporter, _ in totals)
        return {name: (totals.get((name, False), 0), totals.get((name, True), 0)) for name in names}


exports = ExportCounts()
