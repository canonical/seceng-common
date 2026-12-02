"""Fixed-cardinality counters shared by the HTTP listeners of one relay."""

import threading
from typing import Literal

Outcome = Literal["success", "upstream_error", "transport_error", "refused"]
OUTCOMES: tuple[Outcome, ...] = ("success", "upstream_error", "transport_error", "refused")


class RelayMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls = dict.fromkeys(OUTCOMES, 0)
        self._unclaimed: int | None = None

    def record(self, outcome: Outcome) -> None:
        with self._lock:
            self._calls[outcome] += 1

    def set_unclaimed(self, count: int | None) -> None:
        with self._lock:
            self._unclaimed = count

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {"calls": self._calls.copy(), "unclaimed": self._unclaimed}
