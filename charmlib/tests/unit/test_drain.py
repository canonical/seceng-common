"""A running worker restarts by draining in the background, and the unit status says so."""

import json
import pathlib
import typing

import ops
import pytest
from ops import testing

from charmlibs.seceng import drain
from charmlibs.seceng.drain import KEY_CHANGE, RESTART, WorkerRestart, stop_timeout_seconds
from charmlibs.seceng.systemd import ServiceState, SystemDError

_OLD = 'a' * 32
_NEW = 'b' * 32


@pytest.fixture(autouse=True)
def _writable(writable_root: None) -> None:
    """Write the record through the stand-in secure writer, under a test directory."""


class FakeService:
    """A worker unit whose systemd state the test moves, recording what is asked of it."""

    name = 'fixture-worker'

    def __init__(self) -> None:
        self.current = ServiceState('active', _OLD)
        self.calls: list[str] = []
        self.fail: SystemDError | None = None

    def state(self) -> ServiceState:
        if self.fail is not None:
            raise self.fail
        return self.current

    def queue_restart(self) -> None:
        if self.fail is not None:
            raise self.fail
        self.calls.append('queue_restart')

    def restart(self) -> None:
        self.calls.append('restart')


def _restart(tmp_path: pathlib.Path, service: FakeService, **kwargs: typing.Any) -> WorkerRestart:
    holder: dict[str, WorkerRestart] = {}

    class Charm(ops.CharmBase):
        def __init__(self, framework: ops.Framework) -> None:
            super().__init__(framework)
            holder['restart'] = WorkerRestart(self, service, tmp_path, **kwargs)  # type: ignore[arg-type]

    ctx = testing.Context(Charm, meta={'name': 'fixture'})
    with ctx(ctx.on.update_status(), testing.State()) as manager:
        manager.run()
    return holder['restart']


def test_a_restart_is_queued_without_waiting_and_remembers_the_invocation_it_replaces(
    tmp_path: pathlib.Path,
) -> None:
    service = FakeService()
    restart = _restart(tmp_path, service)
    restart.request(RESTART)
    # Queued: systemd drains the worker; nothing here waits for that.
    assert service.calls == ['queue_restart']
    assert json.loads((tmp_path / drain.RECORD).read_text()) == {'reason': RESTART, 'invocation': _OLD}
    assert (tmp_path / drain.RECORD).stat().st_mode & 0o777 == 0o600
    # A key change while draining joins the same restart, and is what the status names.
    restart.request(KEY_CHANGE)
    restart.request(RESTART)
    assert service.calls == ['queue_restart'] * 3
    assert restart.pending() == KEY_CHANGE
    assert json.loads((tmp_path / drain.RECORD).read_text())['invocation'] == _OLD


def test_the_restart_is_complete_only_once_a_new_invocation_has_started(tmp_path: pathlib.Path) -> None:
    service = FakeService()
    restart = _restart(tmp_path, service)
    restart.request(KEY_CHANGE)
    for state in (
        ServiceState('active', _OLD),  # queued, not begun
        ServiceState('deactivating', _OLD),  # draining
        ServiceState('activating', _NEW),  # ExecStartPre: the relay restarts first
    ):
        service.current = state
        assert not restart.completed() and restart.pending() == KEY_CHANGE
    service.current = ServiceState('active', _NEW)
    assert restart.completed()
    assert restart.pending() is None and not (tmp_path / drain.RECORD).exists()
    assert not restart.completed()


def test_a_new_invocation_that_failed_still_ends_the_pending_restart(tmp_path: pathlib.Path) -> None:
    service = FakeService()
    restart = _restart(tmp_path, service)
    restart.request(RESTART)
    service.current = ServiceState('failed', _NEW)
    # The charm's own start check then reports the failed worker.
    assert restart.completed()


def test_a_restart_systemd_refused_is_not_left_pending(tmp_path: pathlib.Path) -> None:
    service = FakeService()
    restart = _restart(tmp_path, service)
    service.fail = SystemDError('systemctl restart failed')
    with pytest.raises(SystemDError):
        restart.request(RESTART)
    assert restart.pending() is None


@pytest.mark.parametrize(
    ('state', 'running', 'message'),
    [
        (ServiceState('deactivating', _OLD), 2, 'key change pending: draining, 2 sandboxes still running'),
        (ServiceState('deactivating', _OLD), 1, 'key change pending: draining, 1 sandbox still running'),
        (ServiceState('active', _OLD), 0, 'key change pending: draining, 0 sandboxes still running'),
        (ServiceState('deactivating', _OLD), None, 'key change pending: draining the worker'),
        (ServiceState('activating', _NEW), 1, 'key change pending: starting the worker'),
    ],
)
def test_the_unit_status_says_what_is_pending_and_what_the_drain_waits_for(
    tmp_path: pathlib.Path, state: ServiceState, running: int | None, message: str
) -> None:
    service = FakeService()
    restart = _restart(tmp_path, service, running=lambda: running, nouns=('sandbox', 'sandboxes'))
    restart.request(KEY_CHANGE)
    service.current = state
    assert restart.status() == ops.MaintenanceStatus(message)


def test_without_a_count_the_status_still_says_the_worker_drains(tmp_path: pathlib.Path) -> None:
    service = FakeService()
    restart = _restart(tmp_path, service)
    assert restart.status() is None
    restart.request(RESTART)
    assert restart.status() == ops.MaintenanceStatus('restart pending: draining the worker')
    service.fail = SystemDError('no answer')
    assert restart.status() == ops.MaintenanceStatus('restart pending: the worker cannot be queried')
    (tmp_path / drain.RECORD).write_text('{')
    assert restart.status() == ops.MaintenanceStatus('restart pending: its saved state is unreadable')
    with pytest.raises(ValueError):
        restart.pending()


def test_the_status_reaches_the_unit_and_loses_to_blocked(tmp_path: pathlib.Path) -> None:
    service = FakeService()

    class Charm(ops.CharmBase):
        def __init__(self, framework: ops.Framework) -> None:
            super().__init__(framework)
            self.restart = WorkerRestart(self, service, tmp_path, running=lambda: 3)  # type: ignore[arg-type]
            framework.observe(self.on.collect_unit_status, self._blocked)

        def _blocked(self, event: ops.CollectStatusEvent) -> None:
            if (tmp_path / 'blocked').exists():
                event.add_status(ops.BlockedStatus('fixture prerequisite missing'))

    (tmp_path / drain.RECORD).write_text(json.dumps({'reason': KEY_CHANGE, 'invocation': _OLD}))
    ctx = testing.Context(Charm, meta={'name': 'fixture'})
    state = ctx.run(ctx.on.update_status(), testing.State())
    assert state.unit_status == testing.MaintenanceStatus('key change pending: draining, 3 activities still running')
    (tmp_path / 'blocked').write_text('')
    state = ctx.run(ctx.on.update_status(), testing.State())
    assert state.unit_status == testing.BlockedStatus('fixture prerequisite missing')


def test_the_stop_timeout_outlasts_the_drain() -> None:
    assert stop_timeout_seconds(9600) == 9600 + drain.STOP_MARGIN_SECONDS
    for invalid in (-1, 1.5, True):
        with pytest.raises(ValueError):
            stop_timeout_seconds(invalid)  # type: ignore[arg-type]


def test_an_unknown_reason_is_refused(tmp_path: pathlib.Path) -> None:
    restart = _restart(tmp_path, FakeService())
    with pytest.raises(ValueError):
        restart.request('upgrade')
