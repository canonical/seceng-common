# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: LGPL-3.0-only

"""Read a bounded, content-free worker health file for charm status."""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import re
import stat
import typing

import ops

_MAX_HEALTH_BYTES = 16384


_UNCHECKED_NOTE = 'queue poll unchecked: DescribeTaskQueue denied'
#: Active without a queue's poll check: Temporal refused to show the worker its pollers.
UNCHECKED_POLL_STATUS = f'worker preflight is ready; {_UNCHECKED_NOTE}'

#: A worker version as charms configure it (``v0.1.0-rc16``); anything else is left out.
_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}')
#: A dependency name shown in a status message; any other is shown as ``other``.
_SHOWN_NAME = re.compile(r'[a-z][a-z0-9_]{0,39}')
_SHOWN_NAMES = 4


def _worker(version: str | None, text: str) -> str:
    """``worker v0.1.0-rc16: <text>`` with a known version, else ``worker <text>``."""
    if version is not None and _VERSION.fullmatch(version):
        return f'worker {version}: {text}'
    return f'worker {text}'


def _failing(dependencies: dict[str, bool]) -> str:
    """`` (s3, temporal)``: the failed checks' names, bounded; empty when none failed."""
    names = sorted({name if _SHOWN_NAME.fullmatch(name) else 'other' for name, ok in dependencies.items() if not ok})
    if not names:
        return ''
    shown = ', '.join(names[:_SHOWN_NAMES])
    more = len(names) - _SHOWN_NAMES
    return f' ({shown}, +{more} more)' if more > 0 else f' ({shown})'


def status_from_health_file(
    path: pathlib.Path,
    *,
    max_age: datetime.timedelta,
    now: datetime.datetime | None = None,
    progress_max_age: datetime.timedelta | None = None,
    worker_version: str | None = None,
) -> ops.StatusBase:
    """Return ready, waiting, or blocked status without exposing file contents.

    The worker owns the file. Missing, old, malformed, and symlinked files are
    treated as unavailable; a current explicit preflight failure is blocked.
    A file is old after three of the writer's own ``update_interval_seconds``;
    ``max_age`` applies only to a writer that does not state its interval.
    When progress_max_age is supplied, every queue in the worker's
    ``task_queues`` must have a recent poll, except a queue it also lists in
    ``unchecked_polls``: Temporal refused to show it its pollers, so the unit is
    active without that check and says so. A queue without a poll waits.
    Scheduled workers can omit it and evaluate their own timer's progress.
    The caller separately checks systemd liveness.

    ``worker_version`` (``v0.1.0-rc16``) leads every message, as in
    ``worker v0.1.0-rc16: preflight is ready``; a blocked unit names the failed
    checks, as in ``worker v0.1.0-rc16: dependencies are not ready (s3)``. Names
    are shown only in the dependency grammar, at most four, never other content.
    """
    if max_age <= datetime.timedelta(0):
        raise ValueError('max_age must be positive')
    if progress_max_age is not None and progress_max_age <= datetime.timedelta(0):
        raise ValueError('progress_max_age must be positive')
    current = now or datetime.datetime.now(datetime.UTC)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError('now must have a timezone')
    try:
        report = _load(path)
        if not _current(report, current, max_age):
            return ops.WaitingStatus(_worker(worker_version, 'health is stale'))
        ready = report['preflight_ok']
        dependencies = report['dependencies']
        if type(ready) is not bool or not isinstance(dependencies, dict) or len(dependencies) > 32:
            raise ValueError('invalid preflight')
        if any(not isinstance(name, str) or type(value) is not bool for name, value in dependencies.items()):
            raise ValueError('invalid dependencies')
        if not ready or not all(dependencies.values()):
            return ops.BlockedStatus(_worker(worker_version, 'dependencies are not ready' + _failing(dependencies)))
        if progress_max_age is not None:
            return _progress_status(report, current, progress_max_age, worker_version)
        return ops.ActiveStatus(_worker(worker_version, 'preflight is ready'))
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return ops.WaitingStatus(_worker(worker_version, 'health is unavailable'))


def activities_in_flight(
    path: pathlib.Path, *, max_age: datetime.timedelta, now: datetime.datetime | None = None
) -> int | None:
    """Return how many activities the worker runs, from a current health file; None if unknown."""
    current = now or datetime.datetime.now(datetime.UTC)
    try:
        report = _load(path)
        count = report.get('in_flight')
        if not _current(report, current, max_age) or type(count) is not int or count < 0:
            return None
        return count
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return None


def _load(path: pathlib.Path) -> dict[str, typing.Any]:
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
    return report


def _current(report: dict[str, typing.Any], current: datetime.datetime, max_age: datetime.timedelta) -> bool:
    """Whether the file is recent: three of its writer's intervals, else ``max_age``."""
    updated = datetime.datetime.fromisoformat(report['updated_at'])
    if updated.tzinfo is None or updated.utcoffset() is None:
        raise ValueError('naive timestamp')
    interval = report.get('update_interval_seconds')
    if interval is not None:
        if type(interval) is not int or not 1 <= interval <= 86400:
            raise ValueError('invalid update interval')
        max_age = 3 * datetime.timedelta(seconds=interval)
    age = current - updated
    return datetime.timedelta(seconds=-30) <= age <= max_age


def _queue_names(report: dict[str, object], key: str) -> list[str]:
    value = report.get(key, [])
    if not isinstance(value, list) or len(value) > 32 or not all(isinstance(q, str) for q in value):
        raise ValueError(f'invalid {key}')
    return value


def _busy(report: dict[str, object]) -> str | None:
    """How a worker with every activity slot in use says so; None when it has a free one.

    A Temporal worker polls only for a free slot, so a full one stops polling while it
    works. Without ``activity_slots`` in the file, any running activity counts as full.
    """
    in_flight = report.get('in_flight')
    slots = report.get('activity_slots')
    if in_flight is None:
        return None
    if type(in_flight) is not int or not 0 <= in_flight <= 2**31 - 1:
        raise ValueError('invalid in-flight count')
    if slots is not None and (type(slots) is not int or not 1 <= slots <= 2**31 - 1):
        raise ValueError('invalid activity slots')
    if slots is None:
        if in_flight <= 0:
            return None
        return f'busy with {in_flight} ' + ('activity' if in_flight == 1 else 'activities')
    if in_flight < slots:
        return None
    return f'busy: {in_flight} of {slots} activity slot{"" if slots == 1 else "s"} in use'


def _progress_status(
    report: dict[str, object],
    current: datetime.datetime,
    progress_max_age: datetime.timedelta,
    version: str | None = None,
) -> ops.StatusBase:
    """Require a recent poll on every served queue, except one whose pollers Temporal refused to show.

    The worker's own ``task_queues`` lists what it serves: a queue that never
    polled has no entry in ``last_polls`` at all, so the polls alone cannot say.
    A worker with every activity slot in use (:func:`_busy`) is active without
    a recent poll, and says it is busy.
    """
    if 'task_queues' not in report:
        return ops.WaitingStatus(_worker(version, 'has not reported its queues'))
    queues = _queue_names(report, 'task_queues')
    exempt = set(_queue_names(report, 'unchecked_polls')) & set(queues)
    polls = report.get('last_polls', {})
    if not isinstance(polls, dict) or len(polls) > 32:
        raise ValueError('invalid polls')
    if not queues:
        return ops.WaitingStatus(_worker(version, 'has not polled its queues'))
    busy = _busy(report)
    excused = False
    for queue in queues:
        if queue in exempt:
            continue
        timestamp = polls.get(queue)
        if not isinstance(timestamp, str):
            if busy is not None:
                excused = True
                continue
            return ops.WaitingStatus(_worker(version, 'has not polled its queues'))
        polled = datetime.datetime.fromisoformat(timestamp)
        if polled.tzinfo is None or polled.utcoffset() is None:
            raise ValueError('naive poll timestamp')
        poll_age = current - polled
        if poll_age < datetime.timedelta(seconds=-30):
            return ops.WaitingStatus(_worker(version, 'has not polled its queues recently'))
        if poll_age > progress_max_age:
            if busy is not None:
                excused = True
                continue
            return ops.WaitingStatus(_worker(version, 'has not polled its queues recently'))
    notes = ['preflight is ready']
    if exempt:
        notes.append(_UNCHECKED_NOTE)
    if excused and busy is not None:
        notes.append(busy)
    return ops.ActiveStatus(_worker(version, '; '.join(notes)))
