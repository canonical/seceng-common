# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
"""Move a worker's LXD runtime image alias only when a worker of that release starts.

The charm stages a release's runtime image (:func:`stage`) before it queues the
worker's drained restart. The worker unit runs :func:`prestart_command` as an
``ExecStartPre=``, without systemd's ``-`` prefix. Once the old worker has
exited, that moves the alias for the release that is starting, and refuses to
start a release whose image is not in place. The unit names that release, the
one its ExecStart runs, in the command.

Once a restart onto a release has completed, :func:`prune` deletes the images
older than the one the alias names and the one it named before.
"""

from __future__ import annotations

__all__ = [
    'APPLIED',
    'PENDING',
    'SWITCH',
    'install',
    'prestart_command',
    'prune',
    'stage',
    'staged',
    'switch_now',
    'unmanaged',
]

import hashlib
import json
import subprocess
from pathlib import Path

from . import _image_switch, utils

PENDING = _image_switch.PENDING
APPLIED = _image_switch.APPLIED
#: The copy of :mod:`._image_switch` the worker unit runs before it starts.
SWITCH = '.image-switch.py'
_LXC = '/snap/bin/lxc'


def prestart_command(root: Path, version: str) -> str:
    """Return the ``ExecStartPre=`` command of a worker unit that starts version.

    A failure must stop the start. Raises ValueError for a malformed version.
    """
    if not _image_switch._VERSION.match(version):
        raise ValueError('invalid worker release')
    return f'/usr/bin/python3 -I {root / SWITCH} {version}'


def install(root: Path) -> None:
    """Place the copy of the switch step the worker unit runs."""
    source = Path(_image_switch.__file__).read_text()
    target = root / SWITCH
    try:
        current = target.read_text()
    except FileNotFoundError:
        current = None
    if current != source:
        with utils.open_file_secure(target, mode=0o700) as stream:
            stream.write(source)


def stage(root: Path, *, alias: str, version: str, tarball: Path, timeout: float = 900) -> str:
    """Import ``version``'s image unless LXD holds it, and stage it for the next worker start.

    The alias is left on the image the running worker launches. Returns the
    image's fingerprint. Raises subprocess.CalledProcessError or
    subprocess.TimeoutExpired if lxc fails, and OSError if the stage cannot be
    recorded.
    """
    with tarball.open('rb') as artifact:
        fingerprint = hashlib.file_digest(artifact, 'sha256').hexdigest()
    # Fingerprints are content identities: a retained image needs no second import.
    if _lxc('image', 'info', fingerprint, check=False, timeout=60).returncode != 0:
        _lxc('image', 'import', str(tarball), timeout=timeout)
    record = {'alias': alias, 'fingerprint': fingerprint, 'version': version}
    try:
        replaced = _image_switch.read_pending(root)
    except ValueError:
        replaced = None
    if replaced is not None and replaced['fingerprint'] != fingerprint:
        # A stage no worker started on: oldest of all, so the next prune takes it.
        history = _image_switch.read_history(root)
        if replaced['fingerprint'] not in history:
            _image_switch.write_history(root, [replaced['fingerprint'], *history])
    with utils.open_file_secure(root / PENDING, mode=0o600) as stream:
        stream.write(json.dumps(record))
    # Validated as the worker's start reads it.
    _image_switch.read_pending(root)
    install(root)
    return fingerprint


def staged(root: Path) -> dict[str, str] | None:
    """Return the image staged for the next worker start, or None. Raises ValueError if unreadable."""
    return _image_switch.read_pending(root)


def switch_now(root: Path, version: str) -> None:
    """Move the alias for version, the running release, now, as a worker start would.

    For an image re-imported for that release. Raises OSError if the alias
    cannot be moved, and ValueError for a malformed version or an unreadable
    stage.
    """
    if not _image_switch.switch(root, version):
        raise OSError('the runtime image alias could not be moved')


def prune(root: Path) -> list[str]:
    """Delete the runtime images older than the alias's current and previous ones.

    Call it once a restart onto the current release has completed. Only images
    recorded here are candidates: ones the alias has named, and stages a later
    stage replaced. One that any alias names, or that is staged for the next
    start, is kept; so is one lxc cannot delete or describe, for the next
    prune to try again. Returns the fingerprints deleted. Raises OSError if
    the record cannot be rewritten.
    """
    history = _image_switch.read_history(root)
    if len(history) <= 2:
        return []
    try:
        pending = staged(root)
    except ValueError:
        pending = None
    left, deleted = [], []
    for fingerprint in history[:-2]:
        image = _lxc('query', f'/1.0/images/{fingerprint}', check=False, timeout=60)
        if image.returncode != 0:
            if b'not found' not in (image.stderr or b'').lower():
                left.append(fingerprint)
            continue
        try:
            aliases = json.loads(image.stdout).get('aliases')
        except (TypeError, ValueError, AttributeError):
            aliases = None
        if aliases != [] or (pending is not None and pending['fingerprint'] == fingerprint):
            left.append(fingerprint)
        elif _lxc('image', 'delete', fingerprint, check=False, timeout=120).returncode == 0:
            deleted.append(fingerprint)
        else:
            left.append(fingerprint)
    _image_switch.write_history(root, [*left, *history[-2:]])
    return deleted


def unmanaged(root: Path) -> None:
    """Forget staged, applied and recorded images: the alias is managed out of band.

    Every start may then run, and :func:`prune` deletes nothing.
    """
    for name in (PENDING, APPLIED, _image_switch.HISTORY):
        (root / name).unlink(missing_ok=True)


def _lxc(*arguments: str, check: bool = True, timeout: float) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([_LXC, *arguments], check=check, capture_output=True, env=utils.clean_env(), timeout=timeout)
