# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
"""Restart the recording service onto its new settings once nothing is registered.

The charm writes the service's new unit and environment in place and leaves
it running on the old ones: systemd reads them only at a start. A copy of this
file beside them runs as the worker unit's ``ExecStartPre``, after the worker
it replaces has drained and exited, so the restart cuts nothing and the
service answers again before the new worker starts. The charm's own hooks
call :func:`restart_if_idle` too.

Run with ``--after-stop`` as the worker unit's ``ExecStopPost``, the copy
removes a service the charm marked for removal (:func:`remove_if_marked`):
the service stops only once the worker has drained, so nothing the worker
still runs loses its model route. Standard library only: no charm code can
be imported when systemd runs the copy.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

CONTROL = Path('/run/seceng-relay/control.sock')
SERVICE = 'seceng-relay'
#: The held restart: the version and settings digest the service restarts onto.
PENDING = '.relay-pending.json'
#: The settings digest and the release the running service was started from.
APPLIED = '.relay-applied'
VERSION = '.relay-version'
#: The service's removal, held until the worker that uses it has stopped: its unit and files.
REMOVE = '.relay-remove.json'
#: How long a restarted service has to answer before the worker starts anyway.
READY_SECONDS = 30
_SYSTEMCTL = '/usr/bin/systemctl'
logger = logging.getLogger(__name__)

Run = Callable[..., 'subprocess.CompletedProcess[bytes]']


def registrations(control: Path) -> int | None:
    """How many registrations the service holds now, from its control socket; None if unknown."""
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


def read_pending(root: Path) -> dict[str, str] | None:
    """Return the held restart, None if there is none, or raise ValueError if it is unreadable."""
    try:
        record = json.loads((root / PENDING).read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise ValueError('unreadable held relay restart') from None
    if (
        not isinstance(record, dict)
        or set(record) != {'version', 'digest'}
        or not all(isinstance(value, str) and value for value in record.values())
    ):
        raise ValueError('unreadable held relay restart')
    return record


def _systemctl(run: Run, *arguments: str, timeout: int) -> int:
    env = {key: value for key, value in os.environ.items() if key not in ('VIRTUAL_ENV', 'PYTHONPATH')}
    result = run([_SYSTEMCTL, *arguments], check=False, capture_output=True, env=env, timeout=timeout)
    return result.returncode


def _write(path: Path, text: str, mode: int) -> None:
    """Replace path with a new regular file, never following a link at its name."""
    temporary = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def restart_if_idle(
    root: Path,
    *,
    control: Path = CONTROL,
    run: Run | None = None,
    ready_seconds: float = READY_SECONDS,
    sleep: Callable[[float], Any] = time.sleep,
) -> bool:
    """Restart the service onto its held settings unless something is registered.

    Returns True once nothing is held, False while the restart stays held: the
    service runs and holds registrations, or cannot say how many. Raises
    ValueError for an unreadable held restart and OSError if systemctl cannot
    run or the record cannot be written.
    """
    run = run or subprocess.run
    pending = read_pending(root)
    if pending is None:
        return True
    try:
        running = _systemctl(run, 'is-active', '--quiet', SERVICE, timeout=10) == 0
    except subprocess.SubprocessError as err:
        raise OSError('systemctl could not report the relay state') from err
    if running and registrations(control) != 0:
        return False
    try:
        restarted = _systemctl(run, 'restart', SERVICE, timeout=120) == 0
    except subprocess.SubprocessError as err:
        raise OSError('systemctl could not restart the relay') from err
    if not restarted:
        raise OSError('systemctl could not restart the relay')
    deadline = time.monotonic() + ready_seconds
    while registrations(control) is None:
        if time.monotonic() >= deadline:
            logger.warning('Restarted relay did not answer in time')
            break
        sleep(0.2)
    _write(root / APPLIED, pending['digest'], 0o600)
    _write(root / VERSION, pending['version'] + '\n', 0o644)
    (root / PENDING).unlink(missing_ok=True)
    return True


def remove_if_marked(root: Path, *, run: Run | None = None) -> bool:
    """Stop, disable and delete the service if the charm marked it for removal.

    Returns whether a removal ran. Raises ValueError for an unreadable mark and
    OSError if systemctl cannot stop the service; the mark then stays.
    """
    run = run or subprocess.run
    try:
        record = json.loads((root / REMOVE).read_text())
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        raise ValueError('unreadable relay removal') from None
    if (
        not isinstance(record, dict)
        or set(record) != {'unit', 'files'}
        or not isinstance(record['unit'], str)
        or not record['unit'].endswith(f'/{SERVICE}.service')
        or not isinstance(record['files'], list)
        or not all(isinstance(path, str) and Path(path).parent.resolve() == root.resolve() for path in record['files'])
    ):
        raise ValueError('unreadable relay removal')
    try:
        # disable reloads systemd itself; the unit file goes once nothing needs it.
        stopped = _systemctl(run, 'disable', '--now', SERVICE, timeout=120) == 0
    except subprocess.SubprocessError as err:
        raise OSError('systemctl could not stop the relay') from err
    if not stopped:
        raise OSError('systemctl could not stop the relay')
    for path in (record['unit'], *record['files']):
        Path(path).unlink(missing_ok=True)
    (root / REMOVE).unlink(missing_ok=True)
    return True


def main(argv: list[str] | None = None) -> int:
    """Run as the worker unit's ExecStartPre, or ExecStopPost with ``--after-stop``.

    Reports the outcome and exits 0: neither step may block the worker.
    """
    logging.basicConfig(stream=sys.stderr, format='%(message)s', level=logging.INFO)
    root = Path(__file__).resolve().parent
    if (sys.argv[1:] if argv is None else argv) == ['--after-stop']:
        try:
            if remove_if_marked(root):
                logger.info('Relay removed after the worker stopped')
        except (OSError, ValueError) as err:
            logger.warning('Relay removal failed: %s', type(err).__name__)
        return 0
    try:
        if restart_if_idle(root):
            return 0
        logger.warning('Relay restart still held: registrations remain')
    except (OSError, ValueError) as err:
        logger.warning('Relay restart failed: %s', type(err).__name__)
    return 0


if __name__ == '__main__':
    sys.exit(main())
