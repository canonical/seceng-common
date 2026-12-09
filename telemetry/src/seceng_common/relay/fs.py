"""The ownership and mode checks every relay path must pass before use."""

from __future__ import annotations

import os
import stat


def private_directory(info: os.stat_result, owner: int | None = None) -> bool:
    """A directory of ``owner`` (default: this process) that nobody else can use.

    Spools hold transcript content, so their directories are neither readable
    nor writable by any other user.
    """
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == (os.geteuid() if owner is None else owner)
        and not info.st_mode & 0o077
    )


def private_file(info: os.stat_result, owner: int | None = None) -> bool:
    """A regular file of ``owner`` with one link that nobody else can use."""
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == (os.geteuid() if owner is None else owner)
        and not info.st_mode & 0o077
        and info.st_nlink == 1
    )
