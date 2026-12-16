"""Best-effort worker heartbeats independent of the worker's task loop."""

from __future__ import annotations

import json
import logging
import math
import re
import threading
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request

from seceng_common.export_metrics import exports
from seceng_common.health import STEP_OUTCOMES, UNCHECKED_POLLS
from seceng_common.names import name_or_other
from seceng_common.no_proxy import opener_for
from seceng_common.vmp_http import NoRedirect, checked_endpoint, checked_token

logger = logging.getLogger(__name__)

# The grammars of VMP's heartbeat model (vmp_api/routers/workers.py).
_UNIT = re.compile(r"[A-Za-z0-9_.:/+-]{1,200}\Z")
_VERSION = re.compile(r"[A-Za-z0-9_.:+-]{0,200}\Z")
_MAX_NAMES = 32
_MAX_INTERVAL_SECONDS = 604800
#: How long one heartbeat waits to connect, and then for each read. A connect to
#: VMP took 3-7 s on staging, so 5 s dropped beats; this stays well inside the
#: default 60 s interval.
TIMEOUT_SECONDS = 15
# VMP answered, and refused the report itself: VMP is up, the body is wrong. A 404
# is an API from before the heartbeat route: rolled back, it costs telemetry only.
_REFUSED = frozenset({400, 404, 413, 422})


class _LocalError(Exception):
    """The report could not be built here; it says nothing about VMP."""


def _names(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)) or len(value) > _MAX_NAMES:
        raise _LocalError("invalid name list")
    return list(dict.fromkeys(name_or_other(item) for item in value))


def _moment(value: Any) -> datetime | None:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value) if isinstance(value, str) else value
    if not isinstance(parsed, datetime) or parsed.utcoffset() is None:
        raise _LocalError("invalid timestamp")
    return parsed.astimezone(UTC)


def _timestamp(value: Any) -> str | None:
    moment = _moment(value)
    return None if moment is None else moment.isoformat()


def heartbeat_body(snapshot: Mapping[str, Any], interval_seconds: int) -> dict[str, Any]:
    """The fields of a snapshot VMP's heartbeat accepts, in the shape it requires.

    This is the one list of what is sent: VMP refuses a heartbeat with any
    other field. A name the shared grammar refuses is sent as ``Other``, like
    everywhere else; an empty ``git_sha`` is sent as absent. Required fields
    are left to VMP, which answers a missing one with a refusal. Without
    ``unchecked_polls`` VMP takes every queue's polls as readable again, which
    is what the snapshot's leaving it out means.
    """
    if not isinstance(snapshot, Mapping):
        raise _LocalError("invalid heartbeat snapshot")
    body: dict[str, Any] = {}
    for key in ("worker", "last_error_class"):
        if key in snapshot:
            value = snapshot[key]
            body[key] = None if value is None and key != "worker" else name_or_other(value)
    if "unit" in snapshot:
        unit = snapshot["unit"]
        if not isinstance(unit, str) or not _UNIT.fullmatch(unit):
            raise _LocalError("invalid unit")
        body["unit"] = unit
    if "version" in snapshot:
        version = snapshot["version"]
        if version is not None and (
            not isinstance(version, str) or not _VERSION.fullmatch(version)
        ):
            raise _LocalError("invalid version")
        body["version"] = version
    if "git_sha" in snapshot:
        sha = snapshot["git_sha"] or None
        body["git_sha"] = None if sha is None else name_or_other(sha)
    if "task_queues" in snapshot:
        body["task_queues"] = _names(snapshot["task_queues"])
    if UNCHECKED_POLLS in snapshot:
        # Queues whose polls Temporal refused to show: VMP holds their poll alerts.
        body[UNCHECKED_POLLS] = sorted(_names(snapshot[UNCHECKED_POLLS]))
    if "last_polls" in snapshot:
        polls = snapshot["last_polls"]
        if not isinstance(polls, Mapping) or len(polls) > _MAX_NAMES:
            raise _LocalError("invalid polls")
        merged: dict[str, datetime | None] = {}
        for queue, value in polls.items():
            name, moment = name_or_other(queue), _moment(value)
            if name in merged:
                # Queues that share the name Other keep the older poll: never claim progress.
                earlier = merged[name]
                moment = None if earlier is None or moment is None else min(earlier, moment)
            merged[name] = moment
        body["last_polls"] = {
            name: None if moment is None else moment.isoformat() for name, moment in merged.items()
        }
    if "in_flight" in snapshot:
        in_flight = snapshot["in_flight"]
        if type(in_flight) is not int or not 0 <= in_flight <= 2**31 - 1:
            raise _LocalError("invalid in-flight count")
        body["in_flight"] = in_flight
    if "preflight_ok" in snapshot:
        if type(snapshot["preflight_ok"]) is not bool:
            raise _LocalError("invalid preflight")
        body["preflight_ok"] = snapshot["preflight_ok"]
    if "dependencies" in snapshot:
        dependencies = snapshot["dependencies"]
        if not isinstance(dependencies, Mapping) or len(dependencies) > _MAX_NAMES:
            raise _LocalError("invalid dependencies")
        checks: dict[str, bool] = {}
        for name, ready in dependencies.items():
            if type(ready) is not bool:
                raise _LocalError("invalid dependency")
            key = name_or_other(name)
            checks[key] = checks.get(key, True) and ready
        body["dependencies"] = checks
    if "last_step_outcome" in snapshot:
        outcome = snapshot["last_step_outcome"]
        body["last_step_outcome"] = outcome if outcome in STEP_OUTCOMES else None
    if "archive_mirror_updated_at" in snapshot:
        body["archive_mirror_updated_at"] = _timestamp(snapshot["archive_mirror_updated_at"])
    body["expected_interval_seconds"] = interval_seconds
    return body


class HeartbeatReporter:
    """Send bounded, best-effort heartbeats on a dedicated daemon thread.

    The snapshot callback returns content-free fields; :func:`heartbeat_body`
    keeps those VMP accepts. Every report tells VMP the interval it should
    expect, so a slower reporter is not taken for a stale one.

    Only VMP's answer decides reachability: a transport failure, a server error
    or a refused credential counts toward ``failure_threshold``. A report this
    process cannot build, one VMP refuses as malformed, or one an API without
    the heartbeat route answers 404, is dropped and counted in
    ``local_failures`` without marking VMP unreachable, and the first of a run
    of each is logged. Nothing propagates into the worker's main loop.
    """

    def __init__(
        self,
        endpoint: str,
        token: str,
        snapshot: Callable[[], dict[str, Any]],
        *,
        interval_seconds: int = 60,
        timeout_seconds: float = TIMEOUT_SECONDS,
        max_body_bytes: int = 16384,
        failure_threshold: int = 3,
    ) -> None:
        checked_endpoint(endpoint)
        checked_token(token)
        if (
            isinstance(interval_seconds, bool)
            or not isinstance(interval_seconds, (int, float))
            or not math.isfinite(interval_seconds)
            or not float(interval_seconds).is_integer()
            or not 1 <= interval_seconds <= _MAX_INTERVAL_SECONDS
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
            or type(max_body_bytes) is not int
            or max_body_bytes <= 0
            or type(failure_threshold) is not int
            or failure_threshold <= 0
        ):
            raise ValueError("invalid heartbeat limits")
        self._endpoint = endpoint
        self._token = token
        self._snapshot = snapshot
        self._interval = int(interval_seconds)
        self._timeout = timeout_seconds
        self._max_body_bytes = max_body_bytes
        self._opener = opener_for(endpoint, NoRedirect())
        self._failure_threshold = failure_threshold
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._sent = 0
        self._dropped = 0
        self._local_failures = 0
        self._answered = False
        self._consecutive_failures = 0
        self._failing: str | None = None
        exports.observe("heartbeat", 0, 0)

    def send_once(self) -> bool:
        """Try one report; no error or credential reaches the caller's logs."""
        try:
            payload = self._payload()
        except Exception as exc:
            self._dropped_report("local", exc)
            return False
        request = Request(
            self._endpoint,
            data=payload,
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    raise ValueError("heartbeat failed")
                # VMP sends this receipt only after committing its database
                # transaction; an arbitrary 2xx page is not proof of a write.
                receipt = response.read(4097)
                if len(receipt) > 4096 or json.loads(receipt) != {"status": "accepted"}:
                    raise ValueError("heartbeat was not acknowledged")
        except HTTPError as exc:
            self._dropped_report(exc.code if exc.code in _REFUSED else "unreachable", exc)
            return False
        except Exception as exc:
            self._dropped_report("unreachable", exc)
            return False
        with self._lock:
            self._sent += 1
            self._answered = True
            self._consecutive_failures = 0
            self._failing = None
        exports.observe("heartbeat", 1, 0)
        return True

    def _payload(self) -> bytes:
        body = heartbeat_body(self._snapshot(), self._interval)
        payload = json.dumps(body, allow_nan=False, separators=(",", ":")).encode()
        if len(payload) > self._max_body_bytes:
            raise _LocalError("heartbeat too large")
        return payload

    def _dropped_report(self, cause: str | int, error: BaseException) -> None:
        with self._lock:
            self._dropped += 1
            if cause == "unreachable":
                self._consecutive_failures += 1
            else:
                self._local_failures += 1
                if cause != "local":
                    # VMP answered: it is reachable, whatever it thought of the body.
                    self._answered = True
                    self._consecutive_failures = 0
            kind = "local" if cause == "local" else "refused" if cause != "unreachable" else cause
            first = self._failing != kind
            self._failing = kind
        exports.observe("heartbeat", 0, 1)
        if not first:
            return
        extra = {"error.class": type(error).__name__}
        if cause == "local":
            logger.warning("Worker heartbeat could not be built", extra=extra)
        elif cause == "unreachable":
            logger.warning("VMP did not acknowledge the worker heartbeat", extra=extra)
        elif cause == 404:
            logger.warning("VMP does not serve worker heartbeats; this API predates them")
        elif cause == 413:
            logger.warning("VMP refused the worker heartbeat as too large")
        else:
            logger.warning("VMP refused the worker heartbeat as malformed")

    def start(self) -> None:
        """Start once; the first heartbeat is sent immediately."""
        with self._lock:
            if self._thread is not None or self._stopping.is_set():
                return
            self._thread = threading.Thread(target=self._run, name="worker-heartbeat", daemon=True)
            self._thread.start()

    def _run(self) -> None:
        while not self._stopping.is_set():
            self.send_once()
            self._stopping.wait(self._interval)

    def stop(self, timeout: float) -> bool:
        """Request shutdown and report whether the sending thread stopped."""
        self._stopping.set()
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(max(0.0, timeout))
        return not thread.is_alive()

    def reachable(self) -> bool | None:
        """Whether VMP answers heartbeats; None until that is known.

        A single dropped heartbeat does not mark VMP unreachable, nothing is
        claimed before VMP first answers, and a report VMP refused still
        proves it is up.
        """
        with self._lock:
            if self._consecutive_failures >= self._failure_threshold:
                return False
            return True if self._answered else None

    def counts(self) -> tuple[int, int]:
        """Return sent and dropped counts for operational metrics."""
        with self._lock:
            return self._sent, self._dropped

    @property
    def local_failures(self) -> int:
        """Reports dropped before or by VMP's validation, not for VMP being unreachable."""
        with self._lock:
            return self._local_failures
