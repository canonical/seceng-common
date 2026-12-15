# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: LGPL-3.0-only
"""Unit-local COS scrape target, independent of the supervised workload."""

from __future__ import annotations

import errno
import hashlib
import importlib
import json
import logging
import os
import pathlib
import re
import socket
import typing

import ops

from . import utils
from .systemd import SystemDError, SystemDService, systemctl

_UNIT_DIR = pathlib.Path('/etc/systemd/system')
_MARKER = '# Managed by charmlibs.seceng supervision\n'
logger = logging.getLogger(__name__)


def _ctl(*args: str, check: bool = True) -> int:
    return systemctl(*args, check=check, timeout=20).returncode


def _write(path: pathlib.Path, data: str) -> None:
    with utils.open_file_secure(path, mode=0o644) as handle:
        handle.write(data)


def _own_contents(path: pathlib.Path) -> str:
    try:
        data = path.read_text()
    except FileNotFoundError:
        return ''
    if not data.startswith(_MARKER):
        raise ValueError('unit name already in use')
    return data


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return int(listener.getsockname()[1])


def _port_taken(port: int) -> bool:
    with socket.socket() as probe:
        try:
            probe.bind(('127.0.0.1', port))
        except OSError as err:
            if err.errno == errno.EADDRINUSE:
                return True
            raise
    return False


class SupervisorMetrics(ops.Object):
    """Reconcile a loopback socket for a related unit running a compatible release.

    Pass the installed release root (containing current), the primary service,
    its package identity, and the configured relay control socket if enabled.
    Use scrape_jobs as the existing COS provider's additional scrape_configs.
    """

    def __init__(
        self,
        charm: ops.CharmBase,
        *,
        root: pathlib.Path,
        service: SystemDService,
        worker: str | None,
        enabled: bool,
        relay_socket: pathlib.Path | None = None,
    ) -> None:
        super().__init__(charm, 'supervisor-metrics')
        self._charm = charm
        self._root = root
        self._service = service.name
        self._basename = self._service + '-supervision'
        self._worker = worker
        self._enabled = enabled
        self._relay_socket = relay_socket
        relation = charm.on['cos-agent']
        for event in (
            relation.relation_joined,
            relation.relation_changed,
            charm.on.config_changed,
            charm.on.upgrade_charm,
            charm.on.start,
            charm.on.update_status,
        ):
            self.framework.observe(event, self._refresh)
        self.framework.observe(relation.relation_broken, self._broken)
        self.framework.observe(charm.on.remove, self._stop)
        self.framework.observe(charm.on.stop, self._stop)

    @property
    def directory(self) -> pathlib.Path:
        return self._root / 'current' / 'share' / 'seceng-supervision'

    @property
    def rules_dir(self) -> str:
        return os.path.relpath(self.directory / 'alerts', self._charm.charm_dir)

    def add_rules(self, existing: dict[str, typing.Any], topology: object) -> dict[str, typing.Any]:
        """Extend a release's existing COS rules when the supervision target is installed."""
        if not self.scrape_jobs():
            return existing
        loader = importlib.import_module('cosl.rules').AlertRules(query_type='promql', topology=topology)
        loader.add_path(self.directory / 'alerts')
        return {**existing, 'groups': [*existing.get('groups', []), *loader.as_dict().get('groups', [])]}

    @property
    def _socket(self) -> pathlib.Path:
        return _UNIT_DIR / (self._basename + '.socket')

    @property
    def _template(self) -> pathlib.Path:
        return _UNIT_DIR / (self._basename + '@.service')

    @property
    def _applied(self) -> pathlib.Path:
        return _UNIT_DIR / (self._basename + '.applied')

    def _namespace(self) -> str | None:
        if not self._enabled or not self._worker:
            return None
        if not re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,99}', self._worker):
            raise ValueError('invalid release identity')
        try:
            with (self.directory / 'catalog.json').open('rb') as source:
                raw = source.read(257)
                if len(raw) > 256:
                    raise ValueError('invalid release supervision catalog')
                value = json.loads(raw)
        except FileNotFoundError:
            return None
        if (
            not isinstance(value, dict)
            or set(value) != {'namespace'}
            or not isinstance(value['namespace'], str)
            or not re.fullmatch(r'[a-z][a-z0-9_]{0,31}', value['namespace'])
        ):
            raise ValueError('invalid release supervision catalog')
        return str(value['namespace'])

    def _existing_port(self) -> int | None:
        contents = _own_contents(self._socket)
        if not contents:
            return None
        match = re.search(r'^ListenStream=127\.0\.0\.1:(\d{1,5})$', contents, re.MULTILINE)
        if not match or not 1024 <= int(match[1]) <= 65535:
            raise ValueError('invalid supervisor socket definition')
        return int(match[1])

    def scrape_jobs(self) -> list[dict[str, typing.Any]]:
        try:
            port = self._existing_port() if self._namespace() is not None and _own_contents(self._applied) else None
        except (OSError, ValueError) as err:
            logger.warning('Unit supervision metrics for %s are not advertised: %s', self._service, type(err).__name__)
            return []
        if port is None:
            return []
        return [
            {
                'job_name': 'supervision',
                'metrics_path': '/metrics',
                'static_configs': [{'targets': [f'127.0.0.1:{port}']}],
            }
        ]

    def _refresh(self, _: ops.EventBase) -> None:
        try:
            if self.model.relations['cos-agent']:
                namespace = self._namespace()
                if namespace is not None:
                    self._enable(namespace)
                    return
            self._disable()
        except (OSError, ValueError, SystemDError) as err:
            logger.warning('Could not reconcile unit supervision metrics for %s: %s', self._service, type(err).__name__)

    def _enable(self, namespace: str) -> None:
        old_template = _own_contents(self._template)
        old_socket = _own_contents(self._socket)
        previous_port = self._existing_port()
        active = bool(previous_port and _ctl('is-active', '--quiet', self._socket.name, check=False) == 0)
        # A port chosen during a previous hook can be occupied after a reboot,
        # or between the initial probe and systemd acquiring the listener.
        port = previous_port if previous_port and (active or not _port_taken(previous_port)) else _free_port()
        script = pathlib.Path(__file__).resolve().with_name('supervisor_scrape.py')
        args = [str(script), namespace, str(self._worker), self._service]
        if self._relay_socket is not None:
            if not self._relay_socket.is_absolute():
                raise ValueError('invalid local socket')
            args.append(str(self._relay_socket))
        if not all(re.fullmatch(r'[a-zA-Z0-9/_.:@+-]+', arg) for arg in args):
            raise ValueError('invalid service argument')
        template = (
            _MARKER
            + f'''[Unit]
Description=Unit supervision scrape
[Service]
ExecStart=/usr/bin/python3 -I {' '.join(args)}
StandardInput=socket
StandardOutput=socket
StandardError=null
RuntimeMaxSec=10s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
ProtectSystem=strict
RestrictAddressFamilies=AF_UNIX
'''
        )
        definition = (
            _MARKER
            + f'''[Unit]
Description=Unit supervision listener
[Socket]
ListenStream=127.0.0.1:{port}
Accept=yes
MaxConnections=8
[Install]
WantedBy=sockets.target
'''
        )
        digest = _MARKER + hashlib.sha256((definition + template).encode()).hexdigest() + '\n'
        if old_template == template and old_socket == definition and _own_contents(self._applied) == digest:
            if active:
                return
        if template != old_template:
            _write(self._template, template)
        if definition != old_socket:
            _write(self._socket, definition)
        _ctl('daemon-reload')
        _ctl('enable', '--now', self._socket.name)
        _write(self._applied, digest)

    def _disable(self) -> None:
        if not any(_own_contents(path) for path in (self._socket, self._template, self._applied)):
            return
        # Validate ownership of every path before stopping or unlinking anything.
        owned = [path for path in (self._socket, self._template, self._applied) if _own_contents(path)]
        if self._socket in owned:
            _ctl('disable', '--now', self._socket.name)
        for path in owned:
            path.unlink(missing_ok=True)
        _ctl('daemon-reload')

    def _broken(self, event: ops.RelationBrokenEvent) -> None:
        if not any(rel.id != event.relation.id for rel in self.model.relations['cos-agent']):
            self._stop(event)

    def _stop(self, _: ops.EventBase) -> None:
        try:
            self._disable()
        except (OSError, ValueError, SystemDError) as err:
            logger.warning('Could not remove unit supervision metrics for %s: %s', self._service, type(err).__name__)
