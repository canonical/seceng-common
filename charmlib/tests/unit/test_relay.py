"""The recording service runs hardened, as its own user, from the active release."""

import collections.abc
import contextlib
import functools
import json
import logging
import os
import pathlib
import pwd
import shlex
import socket
import subprocess
import sys
import threading
import typing
from types import ModuleType

import ops
import pytest
from ops import testing

from charmlibs.seceng import relay, utils
from charmlibs.seceng.relay import RecordingService

from conftest import FakeSubprocess

_AGENT_ENV = """OPENROUTER_API_KEY=fixture-key
OPENROUTER_KEY_NAME=patching-staging
DATABASE_PASSWORD=private
HTTPS_PROXY=http://proxy:3128
"""


@pytest.fixture
def service(tmp_path: pathlib.Path, writable_root: None) -> RecordingService:
    root = tmp_path / 'opt'
    for version in ('1.0', '0.9'):
        binary = root / 'venvs' / version / 'bin' / 'seceng-relay'
        binary.parent.mkdir(parents=True)
        binary.write_text('#!/bin/sh\n')
        binary.chmod(0o755)
    marker = root / 'venvs' / '1.0' / 'lib' / 'python3.12' / 'site-packages' / 'seceng_common' / 'relay' / 'fs.py'
    marker.parent.mkdir(parents=True)
    marker.write_text('')
    units = tmp_path / 'units'
    units.mkdir()
    (root / 'agent.env').write_text(_AGENT_ENV)
    return RecordingService(root, 'backporter', units)


def _user_exists(monkeypatch: pytest.MonkeyPatch, exists: bool) -> None:
    def getpwnam(name: str) -> object:
        if not exists:
            raise KeyError(name)
        return object()

    monkeypatch.setattr(pwd, 'getpwnam', getpwnam)


def test_the_relay_runs_as_its_own_hardened_user(
    service: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    _user_exists(monkeypatch, False)
    calls = fake_subprocess(lambda argv: 1 if 'is-active' in argv else 0)
    service.configure(enabled=True, version='1.0', agent_env=service.root / 'agent.env')
    unit = service.definition.read_text()
    for directive in (
        'User=seceng-relay',
        'Group=seceng-relay',
        'NoNewPrivileges=yes',
        'CapabilityBoundingSet=\n',
        'ProtectSystem=strict',
        # The listener sockets stay in the host /tmp, where LXD dials them.
        'ReadWritePaths=/tmp',
        'ProtectHome=yes',
        'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
        # One number: the unit's limits, and the relay's request budget derived from it.
        'MemoryMax=2147483648\n',
        'MemoryHigh=1610612736\n',
        'SECENG_RELAY_MEMORY_MAX_BYTES=2147483648',
        'MALLOC_ARENA_MAX=2',
        'TasksMax=4096',
        'SECENG_RELAY_ALLOWED_UID=0',
        # Deregistration drains the spool for up to 30 s; the workers wait 45 s for it.
        'SECENG_RELAY_DRAIN_SECONDS=30 ',
    ):
        assert directive in unit
    assert 'PrivateTmp' not in unit and 'MAX_HOST_REQUEST_BYTES' not in unit
    assert service.environment.read_text().splitlines() == [
        'OPENROUTER_API_KEY=fixture-key',
        'OPENROUTER_KEY_NAME=patching-staging',
        'HTTPS_PROXY=http://proxy:3128',
    ]
    commands = [call.argv for call in calls]
    assert commands[0][:2] == ['/usr/sbin/useradd', '--system'] and commands[0][-1] == relay.USER
    assert ['/usr/bin/systemctl', 'restart', 'seceng-relay'] in commands
    assert all('PYTHONPATH' not in call.env and 'VIRTUAL_ENV' not in call.env for call in calls)


def test_a_fresh_unit_installs_and_starts_its_relay_through_the_secure_writer(
    tmp_path: pathlib.Path, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A unit's layout, written by the real primitive: each pair of writes reuses descriptor numbers.
    root = tmp_path / 'opt' / 'seceng-backporting-agent'
    units = tmp_path / 'etc' / 'systemd' / 'system'
    venv = root / 'venvs' / '1.0'
    (venv / 'bin').mkdir(parents=True)
    (venv / 'bin' / 'seceng-relay').write_text('#!/bin/sh\n')
    (venv / 'bin' / 'seceng-relay').chmod(0o755)
    marker = venv / 'lib' / 'python3.12' / 'site-packages' / 'seceng_common' / 'relay' / 'fs.py'
    marker.parent.mkdir(parents=True)
    marker.write_text('')
    units.mkdir(parents=True)
    for directory in (root, units):
        directory.chmod(0o755)
    (root / 'agent.env').write_text(_AGENT_ENV)
    user = pwd.getpwuid(os.getuid()).pw_name
    monkeypatch.setattr(utils, 'open_file_secure', functools.partial(utils.open_file_secure, user=user))
    fake_subprocess(lambda argv: 1 if 'is-active' in argv else 0)
    service = RecordingService(root, 'seceng-backporting-agent', units, worker_service='seceng-backporting-agent')
    assert not service.configure(enabled=True, version='1.0', agent_env=root / 'agent.env')
    assert service.definition.read_text().startswith('# Managed seceng recording service\n')
    assert service.environment.read_text().startswith('OPENROUTER_API_KEY=fixture-key\n')
    assert service.applied.read_text()
    assert service.running_version.read_text() == '1.0\n'


def test_an_unchanged_running_service_is_left_alone(
    service: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    _user_exists(monkeypatch, True)
    calls = fake_subprocess(lambda argv: 0)
    service.configure(enabled=True, version='1.0', agent_env=service.root / 'agent.env')
    assert not any(call.argv[0] == '/usr/sbin/useradd' for call in calls)
    calls.clear()
    service.configure(enabled=True, version='1.0', agent_env=service.root / 'agent.env')
    assert [call.argv[1] for call in calls] == ['is-active']


def test_a_missing_agent_environment_disables_the_relay_and_says_so(
    service: RecordingService,
    fake_subprocess: FakeSubprocess,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _user_exists(monkeypatch, True)
    calls = fake_subprocess(lambda argv: 0)
    service.configure(enabled=True, version='1.0', agent_env=service.root / 'agent.env')
    calls.clear()
    missing = service.root / 'absent.env'
    with caplog.at_level(logging.WARNING, logger='charmlibs.seceng.relay'):
        service.configure(enabled=True, version='1.0', agent_env=missing)
    assert caplog.messages == [
        f'Recording service is disabled for backporter: the agent environment file {missing} is missing'
    ]
    assert calls[0].argv == ['/usr/bin/systemctl', 'disable', '--now', 'seceng-relay.service']
    assert 'PYTHONPATH' not in calls[0].env
    assert not service.definition.exists() and not service.environment.exists()
    caplog.clear()
    # Turned off on purpose: nothing to say.
    service.configure(enabled=False, version='', agent_env=service.root / 'agent.env')
    assert caplog.messages == []


def test_a_release_without_the_service_or_a_foreign_unit_is_refused(
    service: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    _user_exists(monkeypatch, True)
    calls = fake_subprocess(lambda argv: 0)
    agent_env = service.root / 'agent.env'
    with pytest.raises(ValueError, match='invalid worker version'):
        service.configure(enabled=True, version='../1.0', agent_env=agent_env)
    with pytest.raises(ValueError, match='does not provide'):
        service.configure(enabled=True, version='2.0', agent_env=agent_env)
    service.definition.write_text('[Unit]\nDescription=someone else\n')
    with pytest.raises(ValueError, match='already in use'):
        service.configure(enabled=True, version='1.0', agent_env=agent_env)
    assert calls == []


def test_an_older_release_keeps_its_relay_on_root_which_it_requires(
    service: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A charm upgraded before its worker release must not start a relay that refuses root."""
    _user_exists(monkeypatch, False)
    calls = fake_subprocess(lambda argv: 1 if 'is-active' in argv else 0)
    service.configure(enabled=True, version='0.9', agent_env=service.root / 'agent.env')
    unit = service.definition.read_text()
    assert 'User=' not in unit and 'Group=' not in unit
    assert 'NoNewPrivileges=yes' in unit and 'MemoryMax=2147483648' in unit
    assert not any(call.argv[0] == '/usr/sbin/useradd' for call in calls)
    assert relay.runs_unprivileged(service.root / 'venvs' / '1.0')
    assert not relay.runs_unprivileged(service.root / 'venvs' / '0.9')


@contextlib.contextmanager
def _relay_control(path: pathlib.Path, state: dict[str, typing.Any]) -> collections.abc.Iterator[None]:
    """Serve a relay control socket that answers the registrations op from ``state``."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen()
    server.settimeout(0.05)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            with connection:
                state['requests'] = [*state.get('requests', []), connection.recv(1024)]
                connection.sendall(json.dumps({'ok': True, 'active': state['active']}).encode() + b'\n')

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(2)
        server.close()


def _running(argv: list[str]) -> int:
    """Answer as systemctl does on a unit whose relay runs: every call succeeds."""
    return 0


@pytest.fixture
def control(service: RecordingService, tmp_path: pathlib.Path) -> collections.abc.Iterator[dict[str, typing.Any]]:
    state: dict[str, typing.Any] = {'active': 0}
    service.control = tmp_path / 'c.sock'
    with _relay_control(service.control, state):
        yield state


def _restarts(calls: list[typing.Any]) -> int:
    return sum(call.argv[1:2] == ['restart'] for call in calls)


def _installed(service: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch) -> None:
    _user_exists(monkeypatch, True)
    fake_subprocess(_running)
    service.configure(enabled=True, version='1.0', agent_env=service.root / 'agent.env')


def test_a_restart_is_held_while_sandboxes_are_registered(
    service: RecordingService,
    fake_subprocess: FakeSubprocess,
    monkeypatch: pytest.MonkeyPatch,
    control: dict[str, typing.Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    _installed(service, fake_subprocess, monkeypatch)
    before = service.definition.read_text()
    control['active'] = 2
    calls = fake_subprocess(_running)
    applied = service.applied.read_text()
    with caplog.at_level(logging.WARNING, logger='charmlibs.seceng.relay'):
        # Held; a charm without a worker to drain waits for the update pickup.
        assert not service.configure(enabled=True, version='0.9', agent_env=service.root / 'agent.env')
    assert _restarts(calls) == 0
    # Staged for the next start: the running relay keeps the unit it started from.
    assert '/venvs/1.0/' in before and '/venvs/0.9/' in service.definition.read_text()
    assert service.applied.read_text() == applied and service.running_version.read_text() == '1.0\n'
    assert service.pending.stat().st_mode & 0o777 == 0o600
    assert control['requests'] == [b'{"op":"registrations"}\n']
    assert caplog.messages == [
        'Relay restart held for backporter: 2 sandboxes still running, so the new unit and key are not live yet'
    ]


def test_the_held_restart_runs_once_no_sandbox_is_registered(
    service: RecordingService,
    fake_subprocess: FakeSubprocess,
    monkeypatch: pytest.MonkeyPatch,
    control: dict[str, typing.Any],
) -> None:
    _installed(service, fake_subprocess, monkeypatch)
    control['active'] = 1
    service.configure(enabled=True, version='0.9', agent_env=service.root / 'agent.env')
    calls = fake_subprocess(_running)
    assert service.apply_pending() and _restarts(calls) == 0
    control['active'] = 0
    assert not service.apply_pending()
    assert _restarts(calls) == 1
    assert '/venvs/0.9/' in service.definition.read_text()
    assert not service.pending.exists() and service.running_version.read_text() == '0.9\n'
    assert not service.apply_pending() and _restarts(calls) == 1


def test_a_key_rotation_during_a_running_sandbox_does_not_restart(
    service: RecordingService,
    fake_subprocess: FakeSubprocess,
    monkeypatch: pytest.MonkeyPatch,
    control: dict[str, typing.Any],
) -> None:
    _installed(service, fake_subprocess, monkeypatch)
    agent_env = service.root / 'agent.env'
    agent_env.write_text(_AGENT_ENV.replace('fixture-key', 'rotated-key'))
    control['active'] = 1
    calls = fake_subprocess(_running)
    applied = service.applied.read_text()
    service.configure(enabled=True, version='1.0', agent_env=agent_env)
    # The running relay keeps the old key until the held restart runs: systemd reads
    # the staged environment only when it starts the relay again.
    assert _restarts(calls) == 0 and service.applied.read_text() == applied
    assert 'OPENROUTER_API_KEY=rotated-key' in service.environment.read_text()
    assert service.held_status() == ops.MaintenanceStatus('relay restart held: 1 sandbox still running')
    control['active'] = 0
    assert not service.apply_pending()
    assert _restarts(calls) == 1 and service.applied.read_text() != applied


def test_an_uncountable_relay_holds_its_restart_and_says_so(
    service: RecordingService,
    fake_subprocess: FakeSubprocess,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _installed(service, fake_subprocess, monkeypatch)
    # Running, but nothing answers its control socket: a hung or older relay.
    service.control = tmp_path / 'absent.sock'
    calls = fake_subprocess(_running)
    with caplog.at_level(logging.WARNING, logger='charmlibs.seceng.relay'):
        service.configure(enabled=True, version='0.9', agent_env=service.root / 'agent.env')
    assert _restarts(calls) == 0 and service.pending.exists()
    assert 'the running sandboxes cannot be counted' in caplog.text
    assert service.held_status() == ops.MaintenanceStatus('relay restart held: running sandboxes cannot be counted')
    assert service.apply_pending() and _restarts(calls) == 0


def test_a_relay_that_is_not_running_restarts_at_once(
    service: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    _installed(service, fake_subprocess, monkeypatch)
    calls = fake_subprocess(lambda argv: 3 if 'is-active' in argv else 0)
    service.configure(enabled=True, version='0.9', agent_env=service.root / 'agent.env')
    assert _restarts(calls) == 1 and not service.pending.exists()


def test_the_unit_status_shows_the_held_restart(
    service: RecordingService,
    fake_subprocess: FakeSubprocess,
    monkeypatch: pytest.MonkeyPatch,
    control: dict[str, typing.Any],
) -> None:
    from charmlibs.seceng.cos import observe_release
    from charmlibs.seceng.systemd import SystemDService

    _installed(service, fake_subprocess, monkeypatch)
    control['active'] = 3
    service.configure(enabled=True, version='0.9', agent_env=service.root / 'agent.env')

    class Provider(ops.Object):
        def __init__(self, charm: ops.CharmBase, **kwargs: typing.Any) -> None:
            super().__init__(charm, 'fixture-provider')

    library = ModuleType('fixture')
    monkeypatch.setattr(library, 'COSAgentProvider', Provider, raising=False)
    monkeypatch.setattr(library, 'LIBAPI', 0, raising=False)
    monkeypatch.setattr(library, 'LIBPATCH', 27, raising=False)
    monkeypatch.setitem(sys.modules, 'charms.grafana_agent.v0.cos_agent', library)
    monkeypatch.setattr(relay, 'CONTROL', service.control)
    monkeypatch.setattr(relay, 'UNIT_DIR', service.definition.parent)

    class Charm(ops.CharmBase):
        def __init__(self, framework: ops.Framework) -> None:
            super().__init__(framework)
            self.cos_agent = observe_release(
                self,
                root=service.root,
                service=SystemDService('fixture-worker'),
                worker=None,
                endpoints=[],
                relay_socket=service.control,
            )

    meta = {'name': 'backporter', 'provides': {'cos-agent': {'interface': 'cos_agent'}}}
    ctx = testing.Context(Charm, meta=meta)
    calls = fake_subprocess(_running)
    state = ctx.run(ctx.on.update_status(), testing.State())
    assert state.unit_status == testing.MaintenanceStatus('relay restart held: 3 sandboxes still running')
    assert _restarts(calls) == 0
    control['active'] = 0
    state = ctx.run(ctx.on.update_status(), testing.State())
    assert _restarts(calls) == 1 and isinstance(state.unit_status, ops.UnknownStatus)


@pytest.fixture
def wired(service: RecordingService) -> RecordingService:
    """Return the relay of a charm that drains its worker, which applies a held restart."""
    return RecordingService(service.root, 'backporter', service.definition.parent, worker_service='backporter')


def test_a_running_relay_is_never_restarted_from_a_hook_when_the_worker_drains(
    wired: RecordingService,
    fake_subprocess: FakeSubprocess,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _installed(wired, fake_subprocess, monkeypatch)
    state: dict[str, typing.Any] = {'active': 0}
    wired.control = tmp_path / 'w.sock'
    agent_env = wired.root / 'agent.env'
    agent_env.write_text(_AGENT_ENV.replace('fixture-key', 'rotated-key'))
    calls = fake_subprocess(_running)
    with _relay_control(wired.control, state), caplog.at_level(logging.WARNING, logger='charmlibs.seceng.relay'):
        # Nothing is registered, yet a worker may register between the count and a
        # restart: the worker's drained restart applies it instead, race-free.
        assert wired.configure(enabled=True, version='1.0', agent_env=agent_env)
    assert _restarts(calls) == 0 and 'requests' not in state
    assert wired.pending.exists() and 'OPENROUTER_API_KEY=rotated-key' in wired.environment.read_text()
    assert caplog.messages == [
        'Relay restart held for backporter until backporter restarts after its drain, '
        'so the new unit and key are not live yet'
    ]


def test_a_stopped_relay_starts_at_once_even_when_the_worker_drains(
    wired: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    _installed(wired, fake_subprocess, monkeypatch)
    calls = fake_subprocess(lambda argv: 3 if 'is-active' in argv else 0)
    assert not wired.configure(enabled=True, version='0.9', agent_env=wired.root / 'agent.env')
    assert _restarts(calls) == 1 and not wired.pending.exists()


def test_the_update_pickup_waits_while_the_worker_drains(
    wired: RecordingService,
    fake_subprocess: FakeSubprocess,
    monkeypatch: pytest.MonkeyPatch,
    control: dict[str, typing.Any],
) -> None:
    from charmlibs.seceng import drain

    _installed(wired, fake_subprocess, monkeypatch)
    wired.control = control_path = wired.root.parent / 'c.sock'
    assert control_path.exists()
    assert wired.configure(enabled=True, version='0.9', agent_env=wired.root / 'agent.env')
    record = wired.root / drain.RECORD
    record.write_text(json.dumps({'reason': 'restart', 'invocation': ''}))
    calls = fake_subprocess(_running)
    # The worker's ExecStartPre applies it; the drain status already says what waits.
    assert wired.apply_pending() and _restarts(calls) == 0
    assert wired.held_status() is None
    # A restart the ExecStartPre left held, or with no worker restart pending: the safety net.
    record.unlink()
    assert not wired.apply_pending() and _restarts(calls) == 1
    assert wired.running_version.read_text() == '0.9\n'


def test_the_worker_runs_a_copy_of_the_restart_step_before_it_starts(
    wired: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    from charmlibs.seceng import _relay_restart

    _installed(wired, fake_subprocess, monkeypatch)
    assert wired.prestart.read_text() == pathlib.Path(_relay_restart.__file__).read_text()
    assert wired.prestart.stat().st_mode & 0o777 == 0o700
    assert relay.prestart_command(wired.root) == (
        f"/bin/sh -c 'test ! -e {wired.prestart} || exec /usr/bin/python3 -I {wired.prestart}'"
    )
    compile(wired.prestart.read_text(), str(wired.prestart), 'exec')
    wired.configure(enabled=False, version='', agent_env=wired.root / 'agent.env')
    assert not wired.prestart.exists()


def test_the_worker_unit_steps_run_the_copy_only_while_it_is_installed(tmp_path: pathlib.Path) -> None:
    def step(command: str) -> tuple[int, bytes, bytes]:
        # systemd splits the command line on the same quotes.
        result = subprocess.run(shlex.split(command), capture_output=True, timeout=30, check=False)
        return result.returncode, result.stdout, result.stderr

    # With transcript capture off, nothing installs the copy: each worker start and stop says nothing.
    assert step(relay.prestart_command(tmp_path)) == (0, b'', b'')
    assert step(relay.poststop_command(tmp_path)) == (0, b'', b'')
    (tmp_path / relay.PRESTART).write_text('import sys\nprint(sys.argv[1:])\nsys.exit(3)\n')
    assert step(relay.prestart_command(tmp_path)) == (3, b'[]\n', b'')
    assert step(relay.poststop_command(tmp_path)) == (3, b"['--after-stop']\n", b'')
    for unsafe in ("/opt/it's", '/opt/a b', '/opt/$HOME', '/opt/50%', 'opt/relative'):
        with pytest.raises(ValueError, match='invalid relay helper path'):
            relay.prestart_command(pathlib.Path(unsafe))


def _held(root: pathlib.Path, version: str = '0.9') -> None:
    (root / '.relay-pending.json').write_text(json.dumps({'version': version, 'digest': 'd' * 64}))


def test_the_restart_step_restarts_an_idle_relay_and_waits_for_it_to_answer(
    tmp_path: pathlib.Path, fake_subprocess: FakeSubprocess
) -> None:
    from charmlibs.seceng import _relay_restart

    state: dict[str, typing.Any] = {'active': 0}
    socket_path = tmp_path / 'r.sock'
    _held(tmp_path)
    calls = fake_subprocess(_running)
    with _relay_control(socket_path, state):
        assert _relay_restart.restart_if_idle(tmp_path, control=socket_path)
    assert [call.argv[1:] for call in calls] == [['is-active', '--quiet', 'seceng-relay'], ['restart', 'seceng-relay']]
    # Asked once before the restart and once after: it answers, so the worker may start.
    assert state['requests'] == [b'{"op":"registrations"}\n'] * 2
    assert (tmp_path / '.relay-applied').read_text() == 'd' * 64
    assert (tmp_path / '.relay-applied').stat().st_mode & 0o777 == 0o600
    assert (tmp_path / '.relay-version').read_text() == '0.9\n'
    assert not (tmp_path / '.relay-pending.json').exists()
    assert _relay_restart.restart_if_idle(tmp_path, control=socket_path) and len(calls) == 2


@pytest.mark.parametrize('registered', [2, None])
def test_the_restart_step_holds_while_registrations_remain_or_cannot_be_counted(
    tmp_path: pathlib.Path, fake_subprocess: FakeSubprocess, registered: int | None
) -> None:
    from charmlibs.seceng import _relay_restart

    socket_path = tmp_path / 'r.sock'
    _held(tmp_path)
    calls = fake_subprocess(_running)
    with contextlib.ExitStack() as stack:
        if registered is not None:
            stack.enter_context(_relay_control(socket_path, {'active': registered}))
        assert not _relay_restart.restart_if_idle(tmp_path, control=socket_path)
    assert [call.argv[1:] for call in calls] == [['is-active', '--quiet', 'seceng-relay']]
    assert (tmp_path / '.relay-pending.json').exists() and not (tmp_path / '.relay-applied').exists()


def test_the_restart_step_starts_a_stopped_relay_and_records_it_when_it_does_not_answer(
    tmp_path: pathlib.Path, fake_subprocess: FakeSubprocess, caplog: pytest.LogCaptureFixture
) -> None:
    from charmlibs.seceng import _relay_restart

    _held(tmp_path)
    calls = fake_subprocess(lambda argv: 3 if 'is-active' in argv else 0)
    with caplog.at_level(logging.WARNING):
        assert _relay_restart.restart_if_idle(
            tmp_path, control=tmp_path / 'absent.sock', ready_seconds=0.3, sleep=lambda _s: None
        )
    assert [call.argv[1:] for call in calls][-1] == ['restart', 'seceng-relay']
    assert 'Restarted relay did not answer in time' in caplog.messages
    assert (tmp_path / '.relay-version').read_text() == '0.9\n'


def test_the_restart_step_never_stops_the_worker_from_starting(
    tmp_path: pathlib.Path, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    import runpy

    from charmlibs.seceng import _relay_restart

    copy = tmp_path / '.relay-restart.py'
    copy.write_text(pathlib.Path(_relay_restart.__file__).read_text())
    calls = fake_subprocess(_running)
    for pending in (None, '{', json.dumps({'version': '0.9', 'digest': 'd' * 64})):
        if pending is not None:
            (tmp_path / '.relay-pending.json').write_text(pending)
        # Run as systemd runs it: nothing held, an unreadable record, a running relay
        # whose registrations cannot be counted. Each exits 0, restarting nothing.
        with pytest.raises(SystemExit) as exited:
            runpy.run_path(str(copy), run_name='__main__')
        assert exited.value.code == 0
    assert all(call.argv[1] == 'is-active' for call in calls)


def test_a_restart_already_held_asks_for_no_second_worker_restart(
    wired: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    _installed(wired, fake_subprocess, monkeypatch)
    agent_env = wired.root / 'agent.env'
    agent_env.write_text(_AGENT_ENV.replace('fixture-key', 'rotated-key'))
    calls = fake_subprocess(_running)
    assert wired.configure(enabled=True, version='1.0', agent_env=agent_env)
    reloads = sum(call.argv[1:2] == ['daemon-reload'] for call in calls)
    # Every later hook: nothing new to stage, so no new drain and no reload.
    assert not wired.configure(enabled=True, version='1.0', agent_env=agent_env)
    assert sum(call.argv[1:2] == ['daemon-reload'] for call in calls) == reloads == 1
    # A second rotation while the first is held is a new restart to drain for.
    agent_env.write_text(_AGENT_ENV.replace('fixture-key', 'rotated-again'))
    assert wired.configure(enabled=True, version='1.0', agent_env=agent_env)
    assert _restarts(calls) == 0


def test_a_drain_names_what_the_relay_serves() -> None:
    # The charms that run the relay name it from here, keeping the word out of their own code.
    assert relay.REGISTERED == ('sandbox', 'sandboxes')


_DRAINING = b'ActiveState=deactivating\nInvocationID=' + b'a' * 32 + b'\n'
_STOPPED = b'ActiveState=inactive\nInvocationID=\n'


def test_a_removal_waits_for_the_worker_to_drain_and_its_stop_runs_it(
    wired: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    from charmlibs.seceng import _relay_restart

    _installed(wired, fake_subprocess, monkeypatch)
    calls = fake_subprocess(_running, stdout=_DRAINING)
    wired.remove()
    # The worker still drains: its sandboxes keep their model route.
    assert not any('disable' in call.argv for call in calls)
    assert wired.definition.exists() and wired.environment.exists()
    assert relay.poststop_command(wired.root) == (
        f"/bin/sh -c 'test ! -e {wired.prestart} || exec /usr/bin/python3 -I {wired.prestart} --after-stop'"
    )
    # The worker's ExecStopPost, once it has exited.
    calls = fake_subprocess(_running)
    assert _relay_restart.remove_if_marked(wired.root)
    assert [call.argv[1:] for call in calls] == [['disable', '--now', 'seceng-relay']]
    for path in (wired.definition, wired.environment, wired.prestart, wired.running_version, wired.removal):
        assert not path.exists()
    # Every later stop of the worker removes nothing.
    assert not _relay_restart.remove_if_marked(wired.root)


def test_a_stopped_worker_has_its_relay_removed_at_once(
    wired: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    _installed(wired, fake_subprocess, monkeypatch)
    calls = fake_subprocess(_running, stdout=_STOPPED)
    wired.remove()
    assert ['disable', '--now', 'seceng-relay.service'] in [call.argv[1:4] for call in calls]
    assert not wired.definition.exists() and not wired.removal.exists()


def test_a_relay_configured_again_before_the_worker_stops_is_kept(
    wired: RecordingService, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    from charmlibs.seceng import _relay_restart

    _installed(wired, fake_subprocess, monkeypatch)
    fake_subprocess(_running, stdout=_DRAINING)
    wired.remove()
    fake_subprocess(_running)
    wired.configure(enabled=True, version='1.0', agent_env=wired.root / 'agent.env')
    calls = fake_subprocess(_running)
    assert not _relay_restart.remove_if_marked(wired.root)
    assert calls == [] and wired.definition.exists()


def test_the_stop_step_never_fails_the_worker_unit(
    tmp_path: pathlib.Path, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    import runpy

    from charmlibs.seceng import _relay_restart

    copy = tmp_path / '.relay-restart.py'
    copy.write_text(pathlib.Path(_relay_restart.__file__).read_text())
    monkeypatch.setattr(sys, 'argv', [str(copy), '--after-stop'])
    calls = fake_subprocess(lambda argv: 1)
    unit = str(tmp_path / 'seceng-relay.service')
    marks = (
        None,
        '{',
        json.dumps({'unit': '/etc/systemd/system/other.service', 'files': []}),
        json.dumps({'unit': unit, 'files': ['/etc/passwd']}),
        # A systemctl that cannot stop the relay: the mark stays for the next stop.
        json.dumps({'unit': unit, 'files': [str(copy)]}),
    )
    for mark in marks:
        if mark is not None:
            (tmp_path / '.relay-remove.json').write_text(mark)
        with pytest.raises(SystemExit) as exited:
            runpy.run_path(str(copy), run_name='__main__')
        assert exited.value.code == 0
    assert [call.argv[1:] for call in calls] == [['disable', '--now', 'seceng-relay']]
    assert copy.exists() and (tmp_path / '.relay-remove.json').exists()
