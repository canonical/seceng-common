"""Dependency-free result of draining a relay capture."""

from dataclasses import dataclass


@dataclass(frozen=True)
class CaptureResult:
    """Content-free state after draining; drop counters may overlap."""

    observed: int
    dropped: int
    spool_dropped: int
    drained: bool
    spool_usable: bool
    # None denotes a legacy control peer or counters that have not drained.
    sink_rejections: int | None = None
