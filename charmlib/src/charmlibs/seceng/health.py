# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: LGPL-3.0-only

"""Read a bounded, content-free worker health file for charm status."""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import stat

import ops

_MAX_HEALTH_BYTES = 16384


#: Active without a queue's poll check: Temporal refused to show the worker its pollers.
UNCHECKED_POLL_STATUS = 'worker preflight is ready; queue poll unchecked: DescribeTaskQueue denied'


def status_from_health_file(
    path: pathlib.Path,
    *,
    max_age: datetime.timedelta,
    now: datetime.datetime | None = None,
    progress_max_age: datetime.timedelta | None = None,
) -> ops.StatusBase:
    """Return ready, waiting, or blocked status without exposing file contents.

    The worker owns the file. Missing, old, malformed, and symlinked files are
    treated as unavailable; a current explicit preflight failure is blocked.
    When progress_max_age is supplied, every queue must have a recent poll,
    except a queue the worker lists in ``unchecked_polls``: Temporal refused to
    show it its pollers, so the unit is active without that check and says so.
    Scheduled workers can omit it and evaluate their own timer's progress.
    The caller separately checks systemd liveness.
    """
    if max_age <= datetime.timedelta(0):
        raise ValueError('max_age must be positive')
    if progress_max_age is not None and progress_max_age <= datetime.timedelta(0):
        raise ValueError('progress_max_age must be positive')
    current = now or datetime.datetime.now(datetime.UTC)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError('now must have a timezone')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_HEALTH_BYTES:
                raise ValueError('invalid file')
            data = stream.read(_MAX_HEALTH_BYTES + 1)
        if len(data) > _MAX_HEALTH_BYTES:
            raise ValueError('oversize file')
        report = json.loads(data)
        if not isinstance(report, dict) or report.get('schema_version') != 'vmp.worker-health.v1':
            raise ValueError('invalid schema')
        updated = datetime.datetime.fromisoformat(report['updated_at'])
        if updated.tzinfo is None or updated.utcoffset() is None:
            raise ValueError('naive timestamp')
        age = current - updated
        if age < datetime.timedelta(seconds=-30) or age > max_age:
            return ops.WaitingStatus('worker health is stale')
        ready = report['preflight_ok']
        dependencies = report['dependencies']
        if type(ready) is not bool or not isinstance(dependencies, dict) or len(dependencies) > 32:
            raise ValueError('invalid preflight')
        if any(not isinstance(name, str) or type(value) is not bool for name, value in dependencies.items()):
            raise ValueError('invalid dependencies')
        if not ready or not all(dependencies.values()):
            return ops.BlockedStatus('worker dependencies are not ready')
        if progress_max_age is not None:
            return _progress_status(report, current, progress_max_age)
        return ops.ActiveStatus('worker preflight is ready')
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return ops.WaitingStatus('worker health is unavailable')


def _progress_status(
    report: dict[str, object], current: datetime.datetime, progress_max_age: datetime.timedelta
) -> ops.StatusBase:
    """Require a recent poll on every queue, except one whose pollers Temporal refused to show."""
    unchecked = report.get('unchecked_polls', [])
    if not isinstance(unchecked, list) or len(unchecked) > 32 or not all(isinstance(q, str) for q in unchecked):
        raise ValueError('invalid unchecked polls')
    polls = report.get('last_polls')
    if not isinstance(polls, dict) or len(polls) > 32:
        return ops.WaitingStatus('worker has not polled its queues')
    checked = {queue: timestamp for queue, timestamp in polls.items() if queue not in unchecked}
    if not checked and not unchecked:
        return ops.WaitingStatus('worker has not polled its queues')
    for timestamp in checked.values():
        if timestamp is None:
            return ops.WaitingStatus('worker has not polled its queues')
        polled = datetime.datetime.fromisoformat(timestamp)
        if polled.tzinfo is None or polled.utcoffset() is None:
            raise ValueError('naive poll timestamp')
        poll_age = current - polled
        if poll_age < datetime.timedelta(seconds=-30) or poll_age > progress_max_age:
            return ops.WaitingStatus('worker has not polled its queues recently')
    return ops.ActiveStatus(UNCHECKED_POLL_STATUS if unchecked else 'worker preflight is ready')
