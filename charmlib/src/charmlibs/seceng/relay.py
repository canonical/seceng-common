# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
"""Manage the optional local recording service on a sandbox worker's host."""

from __future__ import annotations

import hashlib
import logging
import os
import pwd
import re
import subprocess
from pathlib import Path

from . import journal, utils
from .systemd import SystemDService, systemctl

CONTROL = Path('/run/seceng-relay/control.sock')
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
        self.service = SystemDService('seceng-relay')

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
            self.environment.unlink(missing_ok=True)
            self.applied.unlink(missing_ok=True)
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
Environment=SECENG_RELAY_MAX_HOST_CONNECTIONS=256 SECENG_RELAY_MAX_HOST_REQUEST_BYTES=268435456
Environment=SECENG_RELAY_MAX_SPOOL_BYTES=268435456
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
MemoryHigh=1536M
MemoryMax=2G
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
            return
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
            stream.write(digest)
