"""The recording service runs hardened, as its own user, from the active release."""

import collections.abc
import contextlib
import json
import logging
import pathlib
import pwd
import socket
import sys
import threading
import typing
from types import ModuleType

import ops
import pytest
from ops import testing

from charmlibs.seceng import relay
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
    with caplog.at_level(logging.WARNING, logger='charmlibs.seceng.relay'):
        service.configure(enabled=True, version='0.9', agent_env=service.root / 'agent.env')
    assert _restarts(calls) == 0
    assert service.definition.read_text() == before and '/venvs/1.0/' in before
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
    service.configure(enabled=True, version='1.0', agent_env=agent_env)
    assert _restarts(calls) == 0
    # The running relay keeps the old key until the held restart runs.
    assert 'OPENROUTER_API_KEY=fixture-key' in service.environment.read_text()
    assert service.held_status() == ops.MaintenanceStatus('relay restart held: 1 sandbox still running')
    control['active'] = 0
    assert not service.apply_pending()
    assert 'OPENROUTER_API_KEY=rotated-key' in service.environment.read_text() and _restarts(calls) == 1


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
