"""The recording service runs hardened, as its own user, from the active release."""

import logging
import pathlib
import pwd

import pytest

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
        'MemoryMax=2G',
        'TasksMax=4096',
        'SECENG_RELAY_ALLOWED_UID=0',
        'SECENG_RELAY_MAX_HOST_REQUEST_BYTES=268435456',
    ):
        assert directive in unit
    assert 'PrivateTmp' not in unit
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
    assert 'NoNewPrivileges=yes' in unit and 'MemoryMax=2G' in unit
    assert not any(call.argv[0] == '/usr/sbin/useradd' for call in calls)
    assert relay.runs_unprivileged(service.root / 'venvs' / '1.0')
    assert not relay.runs_unprivileged(service.root / 'venvs' / '0.9')
