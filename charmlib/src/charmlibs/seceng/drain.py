# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
"""Restart a running worker by draining it, without holding a Juju hook for the drain.

:meth:`WorkerRestart.request` asks systemd for a restart and returns. systemd
sends the worker SIGTERM; the worker drains: it takes no new task and lets
the activities it runs finish. Once it exits, systemd runs the unit's
``ExecStartPre`` and starts it again. A later hook sees that the restart has
happened by the unit's new invocation, and the unit status says what is
pending meanwhile. See "Relay restart policy" in
``telemetry/src/seceng_common/relay/README.md``.
"""

from __future__ import annotations

__all__ = [
    'KEY_CHANGE',
    'RECORD',
    'RESTART',
    'STOP_MARGIN_SECONDS',
    'WorkerRestart',
    'stop_timeout_seconds',
]

import json
import logging
import pathlib
import typing

import ops

from . import utils
from .systemd import SystemDError, SystemDService

#: The pending restart: why it was asked for, and the invocation it replaces.
RECORD = '.worker-restart.json'
KEY_CHANGE = 'key change'
RESTART = 'restart'
#: Beyond a worker's drain, for its unit's TimeoutStopSec: the SDK's cancellation
#: of whatever outlasts the drain, and the worker's own shutdown.
STOP_MARGIN_SECONDS = 300
_SETTLING = frozenset({'activating', 'deactivating', 'reloading'})
logger = logging.getLogger(__name__)


def stop_timeout_seconds(drain_seconds: int) -> int:
    """Return the TimeoutStopSec a unit needs so systemd never kills a worker still draining."""
    if type(drain_seconds) is not int or drain_seconds < 0:
        raise ValueError('invalid drain')
    return drain_seconds + STOP_MARGIN_SECONDS


class WorkerRestart(ops.Object):
    """Drain and restart a running worker in the background, and show it in the unit status.

    ``running`` counts what the drain waits for, named by ``nouns`` (one,
    several), or returns None when that cannot be counted.
    """

    def __init__(
        self,
        charm: ops.CharmBase,
        service: SystemDService,
        root: pathlib.Path,
        *,
        running: typing.Callable[[], int | None] | None = None,
        nouns: tuple[str, str] = ('activity', 'activities'),
    ) -> None:
        super().__init__(charm, 'worker-restart')
        self.service = service
        self.record = root / RECORD
        self._running = running
        self._nouns = nouns
        self.framework.observe(charm.on.collect_unit_status, self._on_collect_status)

    def request(self, reason: str) -> None:
        """Queue a drained restart; a key change outranks a plain restart already pending.

        Raises SystemDError if systemd cannot be asked, and OSError if the
        request cannot be recorded.
        """
        if reason not in (KEY_CHANGE, RESTART):
            raise ValueError('invalid restart reason')
        record = self.pending_record()
        created = record is None
        if record is None:
            record = {'reason': reason, 'invocation': self.service.state().invocation}
        elif reason == KEY_CHANGE:
            record['reason'] = KEY_CHANGE
        with utils.open_file_secure(self.record, mode=0o600) as stream:
            stream.write(json.dumps(record))
        try:
            self.service.queue_restart()
        except SystemDError:
            if created:
                self.record.unlink(missing_ok=True)
            raise
        logger.info('Worker %s restart queued: it drains first (%s)', self.service.name, record['reason'])

    def pending_record(self) -> dict[str, str] | None:
        """Return the pending restart, None if none is, or raise ValueError if it is unreadable."""
        try:
            record = json.loads(self.record.read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            raise ValueError('unreadable worker restart') from None
        if (
            not isinstance(record, dict)
            or set(record) != {'reason', 'invocation'}
            or record['reason'] not in (KEY_CHANGE, RESTART)
            or not isinstance(record['invocation'], str)
        ):
            raise ValueError('unreadable worker restart')
        return typing.cast('dict[str, str]', record)

    def pending(self) -> str | None:
        """Return the reason of the pending restart, or None. Raises ValueError if unreadable."""
        record = self.pending_record()
        return None if record is None else record['reason']

    def completed(self) -> bool:
        """Whether the pending restart has happened; it is then no longer pending.

        The worker runs a new invocation that is not still starting. Raises
        SystemDError if systemd cannot be asked, and ValueError for an
        unreadable record.
        """
        record = self.pending_record()
        if record is None:
            return False
        state = self.service.state()
        if state.invocation == record['invocation'] or state.active in _SETTLING:
            return False
        self.record.unlink(missing_ok=True)
        logger.info('Worker %s restarted after its drain', self.service.name)
        return True

    def status(self) -> ops.StatusBase | None:
        """Return the unit status while a restart is pending, or None."""
        try:
            record = self.pending_record()
        except ValueError:
            return ops.MaintenanceStatus('restart pending: its saved state is unreadable')
        if record is None:
            return None
        reason = record['reason']
        try:
            state = self.service.state()
        except SystemDError:
            return ops.MaintenanceStatus(f'{reason} pending: the worker cannot be queried')
        if state.active == 'activating':
            return ops.MaintenanceStatus(f'{reason} pending: starting the worker')
        running = self._running() if self._running is not None else None
        if running is None:
            return ops.MaintenanceStatus(f'{reason} pending: draining the worker')
        noun = self._nouns[0] if running == 1 else self._nouns[1]
        return ops.MaintenanceStatus(f'{reason} pending: draining, {running} {noun} still running')

    def _on_collect_status(self, event: ops.CollectStatusEvent) -> None:
        status = self.status()
        if status is not None:
            event.add_status(status)
