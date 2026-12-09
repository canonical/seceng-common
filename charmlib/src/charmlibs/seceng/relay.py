# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
"""Manage the optional local recording service on a sandbox worker's host.

A restart is held while any sandbox is registered with the relay; see
"Relay restart policy" in ``telemetry/src/seceng_common/relay/README.md``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import pwd
import re
import socket
import subprocess
import typing
from pathlib import Path

import ops

from . import journal, utils
from .systemd import SystemDError, SystemDService, systemctl
from .workload import RELAY_VERSION_FILE

CONTROL = Path('/run/seceng-relay/control.sock')
#: The relay's memory limit. Its unit's MemoryMax and MemoryHigh, and the host request
#: budget the relay derives from it (an eighth, 256 MiB), all follow this one number.
#: Two malloc arenas keep each handler thread from holding the bodies it freed: with
#: one per thread, 16 bodies at the parse cap peaked at 1.26 GiB instead of 0.74.
MEMORY_MAX_BYTES = 2 * 1024 * 1024 * 1024
UNIT_DIR = Path('/etc/systemd/system')
SPOOLS = Path('/var/lib/seceng-relay/steps')
#: The service user: the relay holds the provider key and parses sandbox traffic,
#: so it runs without root. The root worker still reaches its socket and spools.
USER = 'seceng-relay'
_MARKER = '# Managed seceng recording service\n'
_PASSTHROUGH = frozenset(
    {
        'OPENROUTER_API_KEY',
        'OPENROUTER_KEY_NAME',
        'VMP_WORKER_UNIT',
        'VMP_WORKER_GIT_SHA',
        'VMP_WORKER_HEARTBEAT_TOKEN',
        'VMP_HEARTBEAT_ENDPOINT',
        'HTTPS_PROXY',
        'HTTP_PROXY',
        'NO_PROXY',
        'https_proxy',
        'http_proxy',
        'no_proxy',
        'SECENG_RELAY_OTLP_ENDPOINT',
    }
)
logger = logging.getLogger(__name__)


def _ensure_user() -> None:
    """Create the relay's system user and group once, without a home or a login shell."""
    try:
        pwd.getpwnam(USER)
    except KeyError:
        subprocess.run(
            [
                '/usr/sbin/useradd',
                '--system',
                '--user-group',
                '--no-create-home',
                '--home-dir',
                '/nonexistent',
                '--shell',
                '/usr/sbin/nologin',
                USER,
            ],
            check=True,
            capture_output=True,
            timeout=30,
            env=utils.clean_env(),
        )


def registered_sandboxes(control: Path) -> int | None:
    """How many sandboxes the relay serves now, from its control socket; None if unknown."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(control))
            client.sendall(b'{"op":"registrations"}\n')
            with client.makefile('rb') as stream:
                line = stream.readline(1025)
        if len(line) > 1024 or not line.endswith(b'\n'):
            return None
        answer = json.loads(line)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(answer, dict) or set(answer) != {'ok', 'active'} or answer['ok'] is not True:
        return None
    active = answer['active']
    return active if type(active) is int and active >= 0 else None


def runs_unprivileged(venv: Path) -> bool:
    """Whether a release's relay accepts the root worker while running as its own user.

    The charm and the worker release upgrade independently, and an older relay
    refuses any control peer but its own user, so it keeps running as root.
    Releases that accept one ship ``seceng_common/relay/fs.py``.
    """
    return any(venv.glob('lib/python3*/site-packages/seceng_common/relay/fs.py'))


class RecordingService:
    """Install one host service from the active worker's wheelhouse, across credential rotations.

    The service runs as its own system user, if the release's relay supports
    it, with a hardened unit and bounded memory and tasks. Its listener sockets
    stay in the host ``/tmp``, where the LXD daemon dials them, so the unit keeps
    the host ``/tmp`` writable.
    """

    def __init__(self, root: Path, application: str, unit_dir: Path) -> None:
        self.root = root
        self.application = journal.namespace(application)
        self.definition = unit_dir / 'seceng-relay.service'
        self.environment = root / 'relay.env'
        self.applied = root / '.relay-applied'
        #: A restart held while sandboxes are registered: what to install once none is.
        self.pending = root / '.relay-pending.json'
        #: The release the running relay was started from, which pruning keeps.
        self.running_version = root / RELAY_VERSION_FILE
        self.control = CONTROL
        self.service = SystemDService('seceng-relay')

    def sandboxes(self) -> int | None:
        """Sandboxes a restart would cut now: none if the relay is not running, None if unknown."""
        try:
            if not self.service.is_active():
                return 0
        except SystemDError:
            return None
        return registered_sandboxes(self.control)

    def apply_pending(self) -> bool:
        """Run a held restart once no sandbox is registered; return whether one is still held."""
        pending = self._read_pending()
        if pending is None:
            return False
        if self.sandboxes() != 0:
            return True
        self._apply(**pending)
        return False

    def held_status(self) -> ops.StatusBase | None:
        """Return the unit status while a restart is held, or None when nothing is held."""
        if self._read_pending() is None:
            return None
        running = self.sandboxes()
        if running is None:
            return ops.MaintenanceStatus('relay restart held: running sandboxes cannot be counted')
        if running == 0:
            return ops.MaintenanceStatus('relay restart held: applies at the next update')
        noun = 'sandbox' if running == 1 else 'sandboxes'
        return ops.MaintenanceStatus(f'relay restart held: {running} {noun} still running')

    def configure(self, *, enabled: bool, version: str, agent_env: Path) -> None:
        """Activate a release with its filtered environment; leave older releases usable."""
        try:
            old = self.definition.read_text()
        except FileNotFoundError:
            old = ''
        if old and not old.startswith(_MARKER):
            raise ValueError('recording service name already in use')
        if not enabled or not agent_env.exists():
            if enabled:
                # A sandboxed agent loses its model route here: say so.
                logger.warning(
                    'Recording service is disabled for %s: the agent environment file %s is missing',
                    self.application,
                    agent_env,
                )
            if old:
                systemctl('disable', '--now', self.definition.name, timeout=30)
                self.definition.unlink(missing_ok=True)
                self.service.daemon_reload()
            for path in (self.environment, self.applied, self.pending, self.running_version):
                path.unlink(missing_ok=True)
            return
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._+-]*', version):
            raise ValueError('invalid worker version')
        binary = self.root / 'venvs' / version / 'bin' / 'seceng-relay'
        if not os.access(binary, os.X_OK):
            raise ValueError('worker release does not provide the recording service')
        lines = [line for line in agent_env.read_text().splitlines() if line.partition('=')[0] in _PASSTHROUGH]
        data = '\n'.join(lines) + '\n'
        unprivileged = runs_unprivileged(self.root / 'venvs' / version)
        identity = f'User={USER}\nGroup={USER}\n' if unprivileged else ''
        unit = (
            _MARKER
            + f'''[Unit]
Description=Host model recording service
After=network-online.target
[Service]
Type=simple
{identity}LogNamespace={self.application}
UMask=0077
RuntimeDirectory=seceng-relay
RuntimeDirectoryMode=0700
StateDirectory=seceng-relay
StateDirectoryMode=0700
ExecStartPre=/usr/bin/install -d -m 0700 {SPOOLS}
EnvironmentFile={self.environment}
Environment=SECENG_RELAY_CONTROL_SOCKET={CONTROL} SECENG_RELAY_SPOOL_ROOT={SPOOLS}
Environment=SECENG_RELAY_ALLOWED_UID=0 SECENG_RELAY_MAX_REGISTRATIONS=64 SECENG_RELAY_MAX_CONNECTIONS=128
Environment=SECENG_RELAY_DRAIN_SECONDS=2 SECENG_RELAY_SWEEP_SECONDS=3600 SECENG_RELAY_MAX_ACTIVE=8
Environment=SECENG_RELAY_QUEUE_SIZE=16 SECENG_RELAY_MAX_CHUNK_BYTES=1048576 SECENG_RELAY_MAX_REQUEST_BYTES=16777216
Environment=SECENG_RELAY_MAX_RESPONSE_BYTES=16777216 SECENG_RELAY_MAX_EVENT_BYTES=16777216
Environment=SECENG_RELAY_MAX_RECORD_BYTES=33554432 SECENG_RELAY_HEALTH_FILE_ENABLED=1
Environment=SECENG_RELAY_MAX_HOST_CONNECTIONS=256 SECENG_RELAY_MEMORY_MAX_BYTES={MEMORY_MAX_BYTES}
Environment=SECENG_RELAY_MAX_SPOOL_BYTES=268435456 MALLOC_ARENA_MAX=2
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/tmp
ProtectHome=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
MemoryHigh={MEMORY_MAX_BYTES * 3 // 4}
MemoryMax={MEMORY_MAX_BYTES}
TasksMax=4096
ExecStart={binary}
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
'''
        )
        digest = hashlib.sha256((unit + data).encode()).hexdigest()
        if old == unit and self.applied.exists() and self.applied.read_text() == digest and self.service.is_active():
            self.pending.unlink(missing_ok=True)
            return
        # Nothing of ours runs before the first install; otherwise a restart cuts
        # every registered sandbox, a key rotation's included, so it waits for none.
        running = self.sandboxes() if old else 0
        if running != 0:
            self._hold(unit=unit, data=data, version=version, unprivileged=unprivileged)
            if running is None:
                logger.warning(
                    'Relay restart held for %s: the running sandboxes cannot be counted, '
                    'so the new unit and key are not live yet',
                    self.application,
                )
            else:
                logger.warning(
                    'Relay restart held for %s: %d sandboxes still running, so the new unit and key are not live yet',
                    self.application,
                    running,
                )
            return
        self._apply(unit=unit, data=data, version=version, unprivileged=unprivileged)

    def _hold(self, *, unit: str, data: str, version: str, unprivileged: bool) -> None:
        record = {'unit': unit, 'data': data, 'version': version, 'unprivileged': unprivileged}
        with utils.open_file_secure(self.pending, mode=0o600) as stream:
            stream.write(json.dumps(record))

    def _read_pending(self) -> dict[str, typing.Any] | None:
        try:
            record = json.loads(self.pending.read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            raise ValueError('unreadable held relay restart') from None
        if (
            not isinstance(record, dict)
            or set(record) != {'unit', 'data', 'version', 'unprivileged'}
            or not all(isinstance(record[key], str) for key in ('unit', 'data', 'version'))
            or type(record['unprivileged']) is not bool
            or not record['unit'].startswith(_MARKER)
        ):
            raise ValueError('unreadable held relay restart')
        return record

    def _apply(self, *, unit: str, data: str, version: str, unprivileged: bool) -> None:
        if unprivileged:
            _ensure_user()
        with utils.open_file_secure(self.environment, mode=0o600) as stream:
            stream.write(data)
        with utils.open_file_secure(self.definition, mode=0o644) as stream:
            stream.write(unit)
        self.service.daemon_reload()
        self.service.enable()
        self.service.restart()
        with utils.open_file_secure(self.applied, mode=0o600) as stream:
            stream.write(hashlib.sha256((unit + data).encode()).hexdigest())
        with utils.open_file_secure(self.running_version, mode=0o644) as stream:
            stream.write(version + '\n')
        self.pending.unlink(missing_ok=True)


class HeldRelayRestart(ops.Object):
    """Apply a held relay restart at the next update once no sandbox runs, and show it until then."""

    def __init__(self, charm: ops.CharmBase, root: Path, unit_dir: Path | None = None) -> None:
        super().__init__(charm, 'held-relay-restart')
        self.recording = RecordingService(root, charm.app.name, unit_dir or UNIT_DIR)
        self.framework.observe(charm.on.update_status, self._apply)
        self.framework.observe(charm.on.collect_unit_status, self._status)

    def _apply(self, _: ops.EventBase) -> None:
        try:
            self.recording.apply_pending()
        except (OSError, ValueError, SystemDError, subprocess.SubprocessError) as err:
            logger.warning(
                'Could not apply the held relay restart for %s: %s', self.recording.application, type(err).__name__
            )

    def _status(self, event: ops.CollectStatusEvent) -> None:
        try:
            status = self.recording.held_status()
        except (OSError, ValueError):
            status = ops.MaintenanceStatus('relay restart held: its saved state is unreadable')
        if status is not None:
            event.add_status(status)
