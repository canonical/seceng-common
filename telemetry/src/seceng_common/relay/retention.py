"""Safely remove abandoned relay spools after their retention period."""

from __future__ import annotations

import fcntl
import math
import os
import re
import stat
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

SEVEN_DAYS_SECONDS = 7 * 24 * 60 * 60
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.jsonl\Z")


@dataclass(frozen=True)
class SweepResult:
    removed: int = 0
    errors: int = 0
    unclaimed: int = 0


def _safe_directory(fd: int) -> bool:
    info = os.fstat(fd)
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022


def sweep_unclaimed(
    root: Path, *, now: float | None = None, remove_expired: bool = True
) -> SweepResult:
    """Delete old, unclaimed spool files that have no lock, without following symlinks.

    Writers hold an exclusive advisory lock while open; a merging reader must
    hold a shared lock for the whole read. The root and each step directory
    must be owned by this user and not writable by other users. Directory
    entries or file names outside the UUID/JSONL spool layout are left alone.
    Returns counts for relay metrics; a failure never interrupts model calls.
    This function is not scheduled until the relay service wires it in.
    """
    timestamp = time.time() if now is None else now
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
        or not math.isfinite(timestamp)
    ):
        return SweepResult(errors=1)
    cutoff = timestamp - SEVEN_DAYS_SECONDS
    removed = errors = 0
    candidates: set[tuple[int, int]] = set()
    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return SweepResult()
    except OSError:
        return SweepResult(errors=1)
    try:
        if not _safe_directory(root_fd):
            return SweepResult(errors=1)
        for step_name in os.listdir(root_fd):
            try:
                if str(uuid.UUID(step_name)) != step_name:
                    continue
            except ValueError:
                continue
            try:
                step_fd = os.open(
                    step_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd
                )
            except OSError:
                errors += 1
                continue
            try:
                if not _safe_directory(step_fd):
                    errors += 1
                    continue
                for name in os.listdir(step_fd):
                    if not _FILE.fullmatch(name):
                        continue
                    try:
                        fd = os.open(
                            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=step_fd
                        )
                    except OSError:
                        errors += 1
                        continue
                    try:
                        info = os.fstat(fd)
                        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                            continue
                        if not remove_expired or info.st_mtime > cutoff:
                            # A metrics sample must never take the lock a writer or
                            # recovery reader needs. Consult the kernel's lock table below.
                            if info.st_nlink == 1:
                                candidates.add((info.st_dev, info.st_ino))
                            continue
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except BlockingIOError:
                            continue
                        # Check identity again after acquiring the lock. Only
                        # the service owner can modify this private directory.
                        current = os.stat(name, dir_fd=step_fd, follow_symlinks=False)
                        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                            continue
                        if current.st_mtime > cutoff:
                            continue
                        os.unlink(name, dir_fd=step_fd)
                        removed += 1
                    except FileNotFoundError:
                        continue
                    except OSError:
                        errors += 1
                    finally:
                        os.close(fd)
            finally:
                os.close(step_fd)
    except OSError:
        errors += 1
    finally:
        os.close(root_fd)
    if candidates:
        try:
            with open("/proc/locks", encoding="ascii") as locks:
                for line in locks:
                    fields = line.split()
                    if len(fields) >= 6 and fields[1] == "FLOCK":
                        major, minor, inode = fields[5].split(":")
                        candidates.discard((os.makedev(int(major, 16), int(minor, 16)), int(inode)))
        except (OSError, ValueError):
            errors += 1
    return SweepResult(removed=removed, errors=errors, unclaimed=len(candidates))
