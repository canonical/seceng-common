# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only

"""Application-local journal retention for machine charms."""

from __future__ import annotations

import pathlib
import re
import subprocess

from . import utils

_POLICY = '[Journal]\nStorage=persistent\nSystemMaxUse=2G\nRuntimeMaxUse=2G\n'
_RUNTIME = pathlib.Path('/run/systemd')


def namespace(application: str) -> str:
    """Use the deployed application name on this machine, including for auxiliary services."""
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,198}[a-z0-9])?', application):
        raise ValueError('invalid journal application name')
    return application


def _write(path: pathlib.Path, content: str, mode: int) -> None:
    with utils.open_file_secure(path, mode=mode, create_parents=True) as stream:
        stream.write(content)


def ensure_limits(application: str, systemd_dir: pathlib.Path) -> None:
    """Install the budget before starting any writer. Retry an interrupted reload on reconciliation.

    systemd_dir is the system configuration directory (normally /etc/systemd).
    A newly activated journald instance reads its configuration before accepting entries.
    An already running instance must reopen it. Only that namespace is restarted.
    """
    name = namespace(application)
    directory = systemd_dir / f'journald@{name}.conf.d'
    policy = directory / '60-seceng-retention.conf'
    pending = directory / '.seceng-retention-pending'
    try:
        configured = policy.read_text() == _POLICY
    except FileNotFoundError:
        configured = False
    if not configured:
        _write(pending, 'pending\n', 0o600)
        _write(policy, _POLICY, 0o644)
    if pending.exists():
        if (_RUNTIME / f'journal.{name}' / 'stdout').exists():
            try:
                subprocess.run(
                    ['/usr/bin/systemctl', 'try-restart', f'systemd-journald@{name}.service'],
                    env=utils.clean_env(),
                    capture_output=True,
                    check=True,
                    timeout=60,
                )
            except subprocess.SubprocessError as err:
                raise OSError(f'could not apply journal limits for {name}') from err
        pending.unlink(missing_ok=True)
