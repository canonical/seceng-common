"""Authorize fixed DEBUG records for the lifetime of one confirmed Temporal step."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
from typing import TypeGuard
from uuid import UUID

from seceng_common.operational_logging import (
    STEP_DEBUG_LOGGER,
    STEP_DEBUG_MESSAGE,
    RateLimitedHandler,
)

_ACTIVITY = {
    "patch_fetcher": "patch_fetcher_activity",
    "code_fetcher": "code_fetcher_activity",
    "code_forensics": "code_forensics_activity",
    "backporting": "backporter",
    "patch_applier": "patch_applier_activity",
    "patch_review": "patch_review_activity",
    "orig_build": "orig_build_activity",
    "build": "build_activity",
}


@dataclass
class _DebugStep:
    identity: tuple[str, str] | None = None
    closed: bool = False


_current: ContextVar[_DebugStep | None] = ContextVar("seceng_step_debug", default=None)


@contextmanager
def step_debug_scope() -> Iterator[None]:
    """Copies made by owned worker threads expire even if they outlive the activity."""
    step = _DebugStep()
    token = _current.set(step)
    try:
        yield
    finally:
        step.closed = True
        _current.reset(token)


def carry_step_debug[**P, R](fn: Callable[P, R]) -> Callable[P, R]:
    """Pass only this step's revocable authorization into its worker thread."""
    step = _current.get()
    if step is None:
        return fn

    @wraps(fn)
    def call(*args: P.args, **kwargs: P.kwargs) -> R:
        token = _current.set(step)
        try:
            return fn(*args, **kwargs)
        finally:
            _current.reset(token)

    return call


def log_step_debug(logger: logging.Logger, message: str) -> None:
    """Deliver a registered fixed call only to the bounded handler, without widening root DEBUG."""
    step = _current.get()
    if step is None or step.closed or step.identity is None:
        return
    run, uid = step.identity
    for handler in logging.getLogger().handlers:
        if isinstance(handler, RateLimitedHandler):
            handler.step_debug(logger.name, message, {"vmp.run_id": run, "vmp.step_uid": uid})


def _canonical(value: object) -> TypeGuard[str]:
    if not isinstance(value, str) or len(value) != 36:
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def debug_activity_id(run_id: str, step_uid: str) -> str:
    """The dispatched activity ID; it must survive a workflow reset unchanged.

    It names only VMP-verified identities. The Temporal run ID changes when a
    workflow is reset, and Temporal compares recorded activity IDs on replay.
    """
    return f"debug-{run_id}-{step_uid}"


def record_debug_pickup(step_uid: str, response: Mapping[str, object]) -> None:
    """Report queue latency only when dispatch and VMP's live pickup agree."""
    if response.get("debug") is not True and _current.get() is None:
        return
    try:
        from temporalio import activity
    except ImportError:
        return

    step = _current.get()
    if step is not None:
        step.identity = None
    if response.get("debug") is not True or not activity.in_activity():
        return
    info = activity.info()
    run_id = response.get("run_id")
    stage = response.get("stage")
    if (
        response.get("step_uid") != step_uid
        or not _canonical(step_uid)
        or not _canonical(run_id)
        or not isinstance(stage, str)
        or _ACTIVITY.get(stage) != info.activity_type
        or info.activity_id != debug_activity_id(run_id, step_uid)
    ):
        return
    if step is not None:
        if step.closed:
            return
        step.identity = run_id, step_uid
    duration = max(0.0, (info.started_time - info.current_attempt_scheduled_time).total_seconds())
    for handler in logging.getLogger().handlers:
        if isinstance(handler, RateLimitedHandler):
            handler.step_debug(
                STEP_DEBUG_LOGGER,
                STEP_DEBUG_MESSAGE,
                {"vmp.run_id": run_id, "vmp.step_uid": step_uid, "duration_seconds": duration},
            )
