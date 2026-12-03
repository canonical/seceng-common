"""Content-free accounting of Temporal activities for fleet health reports."""

from __future__ import annotations

import asyncio
import json
import re
import threading
from collections.abc import Mapping
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from temporalio import activity
from temporalio.api.enums.v1 import TaskQueueType
from temporalio.api.taskqueue.v1 import TaskQueue
from temporalio.api.workflowservice.v1 import DescribeTaskQueueRequest
from temporalio.exceptions import CancelledError
from temporalio.worker import ActivityInboundInterceptor, ExecuteActivityInput, Interceptor

from seceng_common.health import STEP_OUTCOMES
from seceng_common.step_debug import step_debug_scope


def _returned_outcome(result: Any) -> str | None:
    # Some workers return serialized status JSON. Control activities also use
    # this interceptor; a completion, counter or receipt is not a successful step.
    try:
        if isinstance(result, (str, bytes)):
            if len(result) > 65536:
                return None
            result = json.loads(result)
        value = result.get("status") if isinstance(result, Mapping) else None
        return value if isinstance(value, str) and value in STEP_OUTCOMES else None
    except (TypeError, ValueError, RecursionError, UnicodeError):
        return None


class ActivityTracker(Interceptor):
    """Track running activities without changing their inputs, results or retries.

    An activity start is not a Temporal poll. Poll timestamps are recorded only
    from Temporal's task-queue poller records, never inferred from activity starts.
    Snapshot access is safe from a heartbeat thread while activities run.
    """

    def __init__(self, *, step_activity_types: frozenset[str] | None = None) -> None:
        self._step_activity_types = step_activity_types
        self._lock = threading.Lock()
        self._in_flight = 0
        self._last_error_class: str | None = None
        self._last_step_outcome: str | None = None
        self._last_polls: dict[str, datetime] = {}

    def intercept_activity(self, next: ActivityInboundInterceptor) -> ActivityInboundInterceptor:
        return _TrackedActivity(next, self)

    def _start(self) -> None:
        with self._lock:
            self._in_flight += 1

    def _finish(self, error_class: str | None, outcome: str | None) -> None:
        with self._lock:
            self._in_flight -= 1
            if error_class or outcome is not None:
                self._last_error_class = error_class
            if outcome is not None:
                self._last_step_outcome = outcome

    def _is_step(self) -> bool:
        if self._step_activity_types is None:
            return True
        try:
            return activity.info().activity_type in self._step_activity_types
        except RuntimeError:
            return False

    def record_poll(self, queue: str, timestamp: datetime) -> None:
        """Record a real server-observed poll timestamp, without moving it backwards."""
        if not re.fullmatch(r"[A-Za-z0-9_.:/+-]{1,100}", queue):
            raise ValueError("invalid queue")
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("poll timestamp must be timezone-aware")
        value = timestamp.astimezone(UTC)
        with self._lock:
            if queue not in self._last_polls and len(self._last_polls) >= 32:
                raise ValueError("too many queues")
            if queue not in self._last_polls or value > self._last_polls[queue]:
                self._last_polls[queue] = value

    def snapshot(self) -> dict[str, Any]:
        """Return only content-free fields accepted by the VMP API."""
        with self._lock:
            result: dict[str, Any] = {
                "in_flight": self._in_flight,
                "last_error_class": self._last_error_class,
            }
            if self._last_polls:
                result["last_polls"] = {
                    queue: value.isoformat() for queue, value in self._last_polls.items()
                }
            if self._last_step_outcome is not None:
                result["last_step_outcome"] = self._last_step_outcome
            return result


async def last_poller_access(
    client: Any, queue: str, *, task_type: Literal["activity", "workflow"] = "activity"
) -> datetime | None:
    """Read the last poll of a given type for this exact Temporal client identity.

    A queue may have pollers on many units, so another identity is never used
    as evidence for this worker. An absent record returns None.
    """
    if task_type not in ("activity", "workflow"):
        raise ValueError("invalid Temporal task type")
    identity = client.identity
    if not isinstance(identity, str) or not identity:
        return None
    response = await client.workflow_service.describe_task_queue(
        DescribeTaskQueueRequest(
            namespace=client.namespace,
            task_queue=TaskQueue(name=queue),
            task_queue_type=TaskQueueType.Value(f"TASK_QUEUE_TYPE_{task_type.upper()}"),
        ),
        timeout=timedelta(seconds=3),
    )
    observed = [
        poller.last_access_time.ToDatetime(tzinfo=UTC)
        for poller in response.pollers
        if poller.identity == identity and poller.HasField("last_access_time")
    ]
    return max(observed) if observed else None


class _TrackedActivity(ActivityInboundInterceptor):
    def __init__(self, next: ActivityInboundInterceptor, tracker: ActivityTracker) -> None:
        super().__init__(next)
        self._tracker = tracker

    async def execute_activity(self, input: ExecuteActivityInput) -> Any:
        self._tracker._start()
        error_class = None
        outcome = None
        is_step = self._tracker._is_step()
        try:
            with step_debug_scope():
                result = await self.next.execute_activity(input)
            if is_step:
                # Inspecting a custom mapping must never change the activity result.
                with suppress(Exception):
                    outcome = _returned_outcome(result)
            return result
        except BaseException as exc:
            name = type(exc).__name__
            error_class = name if re.fullmatch(r"[A-Za-z0-9_.:/+-]{1,100}", name) else "Other"
            if is_step:
                outcome = (
                    "cancelled"
                    if isinstance(exc, (asyncio.CancelledError, CancelledError))
                    else "failure"
                )
            raise
        finally:
            self._tracker._finish(error_class, outcome)
