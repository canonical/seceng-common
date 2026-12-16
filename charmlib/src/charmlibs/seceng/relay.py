# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
"""Manage the optional local recording service on a sandbox worker's host.

A restart never cuts a registered sandbox: it is held, and applied when the
worker restarts after its drain; see "Relay restart policy" in
``telemetry/src/seceng_common/relay/README.md``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import pwd
import re
import subprocess
from pathlib import Path

import ops

from . import _relay_restart, journal, utils
from .drain import RECORD as WORKER_RESTART_RECORD
from .systemd import SystemDError, SystemDService, systemctl
from .workload import RELAY_VERSION_FILE

CONTROL = _relay_restart.CONTROL
#: The copy of :mod:`._relay_restart` a worker unit runs before it starts (see prestart_command).
PRESTART = '.relay-restart.py'
#: What a drain waits for while the relay serves the worker: ``drain.WorkerRestart`` nouns.
REGISTERED = ('sandbox', 'sandboxes')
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
    return _relay_restart.registrations(control)


def _helper_command(root: Path, *arguments: str) -> str:
    """Run the copy of :mod:`._relay_restart`, or exit 0 without output while it is not installed.

    The copy is installed only while the relay is configured, but the worker
    unit runs it either way: with transcript capture off, every worker start and
    stop would log that python3 cannot open it.
    """
    helper = str(root / PRESTART)
    # Quoted for systemd and the shell alike: no quote, space, $, % or backslash.
    if not re.fullmatch(r'/[A-Za-z0-9._/+@-]*', helper):
        raise ValueError('invalid relay helper path')
    run = ' '.join(('exec /usr/bin/python3 -I', helper, *arguments))
    return f"/bin/sh -c 'test ! -e {helper} || {run}'"


def prestart_command(root: Path) -> str:
    """Return the worker unit's ``ExecStartPre=-`` command that applies a held relay restart.

    It runs after the worker it replaces has drained and exited, restarts the
    relay if nothing is registered, and waits for it to answer, so the new
    worker never registers a sandbox with a relay about to restart. The ``-``
    prefix belongs in the unit: a failure there must not stop the worker.
    Without a configured relay it does nothing.
    """
    return _helper_command(root)


def poststop_command(root: Path) -> str:
    """Return the worker unit's ``ExecStopPost=-`` command that removes a relay marked for removal.

    It runs once the worker has drained and exited (:meth:`RecordingService.remove`),
    so the relay outlives every sandbox the worker still served. Without a
    configured relay it does nothing.
    """
    return _helper_command(root, '--after-stop')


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

    def __init__(self, root: Path, application: str, unit_dir: Path, *, worker_service: str | None = None) -> None:
        """Manage the relay for ``application``.

        With ``worker_service``, the charm restarts that worker by draining it
        (``drain.WorkerRestart``) whenever :meth:`configure` holds a restart,
        and the worker's unit runs :func:`prestart_command` and
        :func:`poststop_command`: a running relay is then never restarted from
        a hook, and :meth:`remove` stops it only once the worker has drained.
        Without it, a held restart is applied at the next update once no
        sandbox is registered.
        """
        self.root = root
        self.application = journal.namespace(application)
        self.definition = unit_dir / 'seceng-relay.service'
        self.environment = root / 'relay.env'
        self.applied = root / _relay_restart.APPLIED
        #: A restart held while sandboxes may be registered: the release and settings it applies.
        self.pending = root / _relay_restart.PENDING
        #: The release the running relay was started from, which pruning keeps.
        self.running_version = root / RELAY_VERSION_FILE
        self.prestart = root / PRESTART
        #: A removal waiting for the worker to stop, which its ExecStopPost runs.
        self.removal = root / _relay_restart.REMOVE
        self.control = CONTROL
        self.service = SystemDService('seceng-relay')
        self.worker_service = worker_service

    def sandboxes(self) -> int | None:
        """Sandboxes a restart would cut now: none if the relay is not running, None if unknown."""
        try:
            if not self.service.is_active():
                return 0
        except SystemDError:
            return None
        return registered_sandboxes(self.control)

    def _worker_draining(self) -> bool:
        return (self.root / WORKER_RESTART_RECORD).exists()

    def apply_pending(self) -> bool:
        """Run a held restart once no sandbox is registered; return whether one is still held.

        While the worker drains for its restart, the worker's ExecStartPre
        applies it, so nothing is restarted from here meanwhile.
        """
        if self._read_pending() is None:
            return False
        if self._worker_draining():
            return True
        return not _relay_restart.restart_if_idle(self.root, control=self.control)

    def held_status(self) -> ops.StatusBase | None:
        """Return the unit status while a restart is held, or None when nothing is held.

        A worker drain pending for it says so itself (``drain.WorkerRestart``).
        """
        if self._read_pending() is None or self._worker_draining():
            return None
        running = self.sandboxes()
        if running is None:
            return ops.MaintenanceStatus('relay restart held: running sandboxes cannot be counted')
        if running == 0:
            return ops.MaintenanceStatus('relay restart held: applies at the next update')
        noun = 'sandbox' if running == 1 else 'sandboxes'
        return ops.MaintenanceStatus(f'relay restart held: {running} {noun} still running')

    def configure(self, *, enabled: bool, version: str, agent_env: Path) -> bool:
        """Activate a release with its filtered environment; leave older releases usable.

        The new unit and environment are written at once, and a stopped relay
        starts on them; a running one keeps its old unit and key until it
        restarts. Returns True when this call holds a new restart for a charm
        with ``worker_service``: the charm must then drain and restart that
        worker, whose restart applies it. A restart already held returns False,
        so a hold the worker's restart could not apply never restarts it again.
        """
        old = self._definition()
        # Configured again before the worker stopped: the relay stays.
        self.removal.unlink(missing_ok=True)
        if not enabled or not agent_env.exists():
            if enabled:
                # A sandboxed agent loses its model route here: say so.
                logger.warning(
                    'Recording service is disabled for %s: the agent environment file %s is missing',
                    self.application,
                    agent_env,
                )
            self._remove_now(old)
            return False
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
Environment=SECENG_RELAY_DRAIN_SECONDS=30 SECENG_RELAY_SWEEP_SECONDS=3600 SECENG_RELAY_MAX_ACTIVE=8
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
        self._install_prestart()
        if old == unit and self.applied.exists() and self.applied.read_text() == digest and self.service.is_active():
            self.pending.unlink(missing_ok=True)
            return False
        # Written now, live at the next start: systemd reads both only then.
        try:
            staged = old == unit and self.environment.read_text() == data
        except FileNotFoundError:
            staged = False
        if not staged:
            self._install(unit=unit, data=data, unprivileged=unprivileged)
        # Nothing of ours runs before the first install, nor while the relay is stopped.
        # Otherwise a restart cuts every registered sandbox, a key rotation's included.
        if not old or not self.service.is_active():
            self._restart(version=version, digest=digest)
            return False
        # A drained worker restart applies it race-free; without one, wait for no sandbox.
        running = None if self.worker_service else self.sandboxes()
        if running == 0:
            self._restart(version=version, digest=digest)
            return False
        if staged and self.pending.exists():
            return False
        self._hold(version=version, digest=digest)
        if self.worker_service:
            logger.warning(
                'Relay restart held for %s until %s restarts after its drain, so the new unit and key are not live yet',
                self.application,
                self.worker_service,
            )
        elif running is None:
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
        return self.worker_service is not None

    def remove(self) -> None:
        """Remove the relay, but only once the worker it serves has drained.

        With ``worker_service`` still running or stopping, the removal is
        recorded and the worker unit's ExecStopPost (:func:`poststop_command`)
        runs it when the worker exits: a relay stopped first would cut every
        sandbox the drain waits for. A worker that cannot be queried counts as
        running. Otherwise the relay is removed at once.
        """
        old = self._definition()
        if self.worker_service is not None and old:
            files = [str(path) for path in self._files()]
            with utils.open_file_secure(self.removal, mode=0o600) as stream:
                stream.write(json.dumps({'unit': str(self.definition), 'files': files}))
            # Marked before the worker is asked, so a worker that stops meanwhile still runs it.
            try:
                stopped = SystemDService(self.worker_service).state().active in ('inactive', 'failed')
            except SystemDError:
                stopped = False
            if not stopped:
                logger.info('Relay for %s stops once %s has drained', self.application, self.worker_service)
                return
        self._remove_now(old)
        self.removal.unlink(missing_ok=True)

    def _definition(self) -> str:
        try:
            old = self.definition.read_text()
        except FileNotFoundError:
            return ''
        if not old.startswith(_MARKER):
            raise ValueError('recording service name already in use')
        return old

    def _files(self) -> tuple[Path, ...]:
        return (self.environment, self.applied, self.pending, self.running_version, self.prestart)

    def _remove_now(self, old: str) -> None:
        if old:
            systemctl('disable', '--now', self.definition.name, timeout=30)
            self.definition.unlink(missing_ok=True)
            self.service.daemon_reload()
        for path in self._files():
            path.unlink(missing_ok=True)

    def _install_prestart(self) -> None:
        source = Path(_relay_restart.__file__).read_text()
        try:
            current = self.prestart.read_text()
        except FileNotFoundError:
            current = None
        if current != source:
            with utils.open_file_secure(self.prestart, mode=0o700) as stream:
                stream.write(source)

    def _hold(self, *, version: str, digest: str) -> None:
        with utils.open_file_secure(self.pending, mode=0o600) as stream:
            stream.write(json.dumps({'version': version, 'digest': digest}))

    def _read_pending(self) -> dict[str, str] | None:
        return _relay_restart.read_pending(self.root)

    def _install(self, *, unit: str, data: str, unprivileged: bool) -> None:
        if unprivileged:
            _ensure_user()
        with utils.open_file_secure(self.environment, mode=0o600) as stream:
            stream.write(data)
        with utils.open_file_secure(self.definition, mode=0o644) as stream:
            stream.write(unit)
        self.service.daemon_reload()
        self.service.enable()

    def _restart(self, *, version: str, digest: str) -> None:
        self.service.restart()
        with utils.open_file_secure(self.applied, mode=0o600) as stream:
            stream.write(digest)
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
