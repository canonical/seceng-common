"""Content-free accounting of Temporal activities for fleet health reports."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from collections.abc import Mapping
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from temporalio import activity
from temporalio.api.enums.v1 import TaskQueueType
from temporalio.api.taskqueue.v1 import TaskQueue
from temporalio.api.workflowservice.v1 import DescribeTaskQueueRequest
from temporalio.exceptions import CancelledError
from temporalio.service import RPCError, RPCStatusCode
from temporalio.worker import ActivityInboundInterceptor, ExecuteActivityInput, Interceptor

from seceng_common.health import STEP_OUTCOMES, UNCHECKED_POLLS
from seceng_common.names import error_class_name, name_or_other
from seceng_common.step_debug import step_debug_scope

logger = logging.getLogger(__name__)

#: After Temporal refuses to show a queue's pollers, ask again only after this
#: long, doubling per refusal up to the cap: the refusal is usually a standing
#: permission, and every observation would otherwise repeat the denied call.
DENIED_RETRY_SECONDS = 300.0
DENIED_RETRY_MAX_SECONDS = 3600.0


def _returned_outcome(result: Any) -> tuple[str | None, str | None]:
    """A step's returned status, and the code of a returned failure as its error class.

    Agents return failures (``{"status": "failure", "error": {"code": ...}}``)
    rather than raise them, so the code is the only error class there is.
    """
    # Some workers return serialized status JSON. Control activities also use
    # this interceptor; a completion, counter or receipt is not a successful step.
    try:
        if isinstance(result, (str, bytes)):
            if len(result) > 65536:
                return None, None
            result = json.loads(result)
        if not isinstance(result, Mapping):
            return None, None
        value = result.get("status")
        if not isinstance(value, str) or value not in STEP_OUTCOMES:
            return None, None
        error = result.get("error")
        code = error.get("code") if value == "failure" and isinstance(error, Mapping) else None
        return value, None if code is None else name_or_other(code)
    except (TypeError, ValueError, RecursionError, UnicodeError):
        return None, None


class ActivityTracker(Interceptor):
    """Track running activities without changing their inputs, results or retries.

    An activity start is not a Temporal poll. Poll timestamps are recorded only
    from Temporal's task-queue poller records, never inferred from activity starts.
    A queue whose poller records Temporal refuses to show this identity is
    unchecked rather than unpolled (see :func:`observe_polls`).
    Snapshot access is safe from a heartbeat thread while activities run.
    """

    def __init__(self, *, step_activity_types: frozenset[str] | None = None) -> None:
        self._step_activity_types = step_activity_types
        self._lock = threading.Lock()
        self._in_flight = 0
        self._activity_slots: int | None = None
        self._last_error_class: str | None = None
        self._last_step_outcome: str | None = None
        self._last_polls: dict[str, datetime] = {}
        self._unchecked_polls: set[str] = set()
        # Per refused queue: when to ask Temporal again, and the current delay.
        self._denied_retry: dict[str, tuple[float, float]] = {}
        self._clock = time.monotonic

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

    def set_activity_slots(self, slots: int) -> None:
        """Record how many activities the worker runs at once (its ``max_concurrent_activities``).

        The health file carries it, so a charm reads a worker with every slot in use,
        which does not poll, as busy rather than stalled. The heartbeat leaves it out.
        """
        if type(slots) is not int or not 1 <= slots <= 2**31 - 1:
            raise ValueError("invalid activity slots")
        with self._lock:
            self._activity_slots = slots

    def _is_step(self) -> bool:
        if self._step_activity_types is None:
            return True
        try:
            return activity.info().activity_type in self._step_activity_types
        except RuntimeError:
            return False

    def record_poll(self, queue: str, timestamp: datetime) -> None:
        """Record a real server-observed poll timestamp, without moving it backwards.

        A queue name the shared grammar refuses is recorded as ``Other``.
        """
        queue = name_or_other(queue)
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("poll timestamp must be timezone-aware")
        value = timestamp.astimezone(UTC)
        with self._lock:
            if queue not in self._last_polls and len(self._last_polls) >= 32:
                raise ValueError("too many queues")
            if queue not in self._last_polls or value > self._last_polls[queue]:
                self._last_polls[queue] = value

    def record_poll_unchecked(self, queue: str) -> bool:
        """Record that Temporal refused to show this queue's pollers; True if newly so.

        Each refusal also postpones the next question for this queue
        (:data:`DENIED_RETRY_SECONDS`, doubling up to :data:`DENIED_RETRY_MAX_SECONDS`).
        """
        queue = name_or_other(queue)
        with self._lock:
            if queue not in self._unchecked_polls and len(self._unchecked_polls) >= 32:
                raise ValueError("too many queues")
            _, previous = self._denied_retry.get(queue, (0.0, 0.0))
            delay = (
                DENIED_RETRY_SECONDS
                if previous <= 0
                else min(DENIED_RETRY_MAX_SECONDS, previous * 2)
            )
            self._denied_retry[queue] = (self._clock() + delay, delay)
            if queue in self._unchecked_polls:
                return False
            self._unchecked_polls.add(queue)
            return True

    def clear_poll_unchecked(self, queue: str) -> None:
        """Forget an earlier refusal: the latest answer for this queue was not one."""
        queue = name_or_other(queue)
        with self._lock:
            self._unchecked_polls.discard(queue)
            self._denied_retry.pop(queue, None)

    def poll_check_due(self, queue: str) -> bool:
        """Whether to ask Temporal for this queue's pollers now, or wait out a refusal."""
        queue = name_or_other(queue)
        with self._lock:
            retry = self._denied_retry.get(queue)
            return retry is None or self._clock() >= retry[0]

    def snapshot(self) -> dict[str, Any]:
        """Return only content-free fields: VMP's, and the health file's slot count."""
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
            if self._unchecked_polls:
                # Left out once every queue's polls can be read: VMP then clears it.
                result[UNCHECKED_POLLS] = sorted(self._unchecked_polls)
            if self._activity_slots is not None:
                # For the health file only: heartbeat_body does not send it.
                result["activity_slots"] = self._activity_slots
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


async def observe_polls(
    client: Any,
    tracker: ActivityTracker,
    queue: str,
    *,
    task_types: tuple[Literal["activity", "workflow"], ...] = ("activity",),
) -> None:
    """Record this identity's oldest latest poll across task types, or that it is unchecked.

    Only a PERMISSION_DENIED answer to DescribeTaskQueue leaves the queue
    unchecked, and the charm then reports the unit Active on its other checks.
    After a refusal the queue stays unchecked without asking again until its
    retry time (:meth:`ActivityTracker.poll_check_due`). An answer without this
    identity's poller records nothing, so the unit waits; any other failure is
    raised for the caller and records nothing. Either one ends an earlier refusal.
    """
    if not task_types:
        raise ValueError("no Temporal task type")
    if not tracker.poll_check_due(queue):
        return
    denied = False
    try:
        polls = [await last_poller_access(client, queue, task_type=kind) for kind in task_types]
    except RPCError as exc:
        denied = exc.status == RPCStatusCode.PERMISSION_DENIED
        if not denied:
            raise
        if tracker.record_poll_unchecked(queue):
            logger.warning(
                "Task queue polls cannot be read; the queue poll is unchecked",
                extra={
                    "error.class": type(exc).__name__,
                    "temporal.task_queue": name_or_other(queue),
                },
            )
        return
    finally:
        if not denied:
            tracker.clear_poll_unchecked(queue)
    observed = [poll for poll in polls if poll is not None]
    if len(observed) == len(polls):
        tracker.record_poll(queue, min(observed))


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
                    outcome, error_class = _returned_outcome(result)
            return result
        except BaseException as exc:
            error_class = error_class_name(exc)
            if is_step:
                outcome = (
                    "cancelled"
                    if isinstance(exc, (asyncio.CancelledError, CancelledError))
                    else "failure"
                )
            raise
        finally:
            self._tracker._finish(error_class, outcome)
