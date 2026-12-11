# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
"""Point the runtime image alias at the image of the worker release that is starting.

The charm imports a release's runtime image when it queues the worker's
restart and stages it here, leaving the alias on the image the running worker
launches. A copy of this file runs as the worker unit's ``ExecStartPre``, once
the old worker has drained and exited, with the release starting as its
argument: the one the unit's ExecStart runs. If that is the staged release, it
moves the alias to the staged image. If the alias was last moved
for another release, and nothing is staged for this one, it fails, and so does
the start, which systemd retries. A draining worker never launches the new
image, and a new worker never launches the old one. Standard library only: no
charm code can be imported when systemd runs the copy.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

#: The image staged for the next worker start: its alias, fingerprint and release.
PENDING = '.image-pending.json'
#: The release the alias was last moved for.
APPLIED = '.image-applied'
#: The images pruning may delete, oldest first: every one the alias has named,
#: the one it names now last, and every staged one a later stage replaced.
HISTORY = '.image-history.json'
_LXC = '/snap/bin/lxc'
_ALIAS = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_FINGERPRINT = re.compile(r'[0-9a-f]{64}\Z')
_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z')
logger = logging.getLogger(__name__)

Run = Callable[..., 'subprocess.CompletedProcess[bytes]']


def read_pending(root: Path) -> dict[str, str] | None:
    """Return the staged image, None if nothing is staged, or raise ValueError if unreadable."""
    try:
        record = json.loads((root / PENDING).read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise ValueError('unreadable staged runtime image') from None
    if (
        not isinstance(record, dict)
        or set(record) != {'alias', 'fingerprint', 'version'}
        or not all(isinstance(value, str) for value in record.values())
        or not _ALIAS.match(record['alias'])
        or not _FINGERPRINT.match(record['fingerprint'])
        or not _VERSION.match(record['version'])
    ):
        raise ValueError('unreadable staged runtime image')
    return record


def read_history(root: Path) -> list[str]:
    """Return the recorded image fingerprints, oldest first; none if unrecorded or unreadable."""
    try:
        history = json.loads((root / HISTORY).read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(history, list) or not all(isinstance(item, str) and _FINGERPRINT.match(item) for item in history):
        return []
    return list(dict.fromkeys(history))


def write_history(root: Path, history: list[str]) -> None:
    _write(root / HISTORY, json.dumps(history) + '\n')


def _lxc(run: Run, *arguments: str) -> int:
    return _run_lxc(run, *arguments).returncode


def _run_lxc(run: Run, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    env = {key: value for key, value in os.environ.items() if key not in ('VIRTUAL_ENV', 'PYTHONPATH')}
    return run([_LXC, *arguments], check=False, capture_output=True, env=env, timeout=120)


def _target(alias: subprocess.CompletedProcess[bytes]) -> str | None:
    """Return the fingerprint an alias query names, or None."""
    try:
        target = json.loads(alias.stdout).get('target')
    except (TypeError, ValueError, AttributeError):
        return None
    return target if isinstance(target, str) and _FINGERPRINT.match(target) else None


def switch(root: Path, version: str, *, run: Run | None = None) -> bool:
    """Move the alias for version, the release starting; return whether the worker may start.

    Raises ValueError for a malformed version or an unreadable staged image,
    and OSError if lxc cannot run.
    """
    if not isinstance(version, str) or not _VERSION.match(version):
        raise ValueError('invalid worker release')
    run = run or subprocess.run
    pending = read_pending(root)
    try:
        applied = (root / APPLIED).read_text().strip()
    except FileNotFoundError:
        applied = None
    if pending is None or pending['version'] != version:
        # Started without its image staged: fine only if the alias is already this release's.
        return applied is None or applied == version
    alias, fingerprint = pending['alias'], pending['fingerprint']
    endpoint = f'/1.0/images/aliases/{alias}'
    try:
        found = _run_lxc(run, 'query', endpoint)
        exists = found.returncode == 0
        previous = _target(found) if exists else None
        payload = {'target': fingerprint} if exists else {'name': alias, 'target': fingerprint}
        moved = (
            _lxc(
                run,
                'query',
                '--request',
                'PUT' if exists else 'POST',
                '--data',
                json.dumps(payload),
                endpoint if exists else '/1.0/images/aliases',
            )
            == 0
        )
    except subprocess.SubprocessError as err:
        raise OSError('lxc could not move the runtime image alias') from err
    if not moved:
        return False
    # The image the alias left is the previous one, kept for a revert. The
    # record only guides pruning, so failing to write it never stops a start.
    history = [item for item in read_history(root) if item not in (previous, fingerprint)]
    try:
        write_history(root, [*history, *([previous] if previous not in (None, fingerprint) else []), fingerprint])
    except OSError as err:
        logger.warning('Runtime image history not recorded: %s', type(err).__name__)
    _write(root / APPLIED, version + '\n')
    (root / PENDING).unlink(missing_ok=True)
    return True


def _write(path: Path, text: str) -> None:
    """Replace path with a new regular file, never following a link at its name."""
    temporary = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def main() -> int:
    """Run as the worker unit's ExecStartPre: a non-zero exit stops the worker from starting."""
    logging.basicConfig(stream=sys.stderr, format='%(message)s', level=logging.INFO)
    try:
        if switch(Path(__file__).resolve().parent, sys.argv[1] if len(sys.argv) == 2 else ''):
            return 0
        logger.warning('Runtime image for this worker release is not in place; not starting')
    except (OSError, ValueError) as err:
        logger.warning('Runtime image switch failed: %s; not starting', type(err).__name__)
    return 1


if __name__ == '__main__':
    sys.exit(main())
