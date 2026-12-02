"""Local experiment for the recording relay's private, durable spool."""

from __future__ import annotations

import contextlib
import fcntl
import os
import stat
import threading
from pathlib import Path
from typing import Any

from seceng_common.json_codec import dumps
from seceng_common.scrubber import Scrubber


class RelaySpool:
    """Append redacted JSONL and fsync each record without failing a model call.

    This experiment does not implement listener registration, HTTP forwarding,
    cleanup or merging. A failed spool is unusable because a write may be partial.
    The caller must also protect the parent directory's ancestors; the final
    directory itself is checked and opened without following a symlink.
    """

    def __init__(
        self,
        path: Path,
        scrubber: Scrubber,
        *,
        max_record_bytes: int,
        max_total_bytes: int | None = None,
    ) -> None:
        self._scrubber = scrubber
        self._max_record_bytes = max_record_bytes
        self._max_total_bytes = max_total_bytes
        self._written_bytes = 0
        self._lock = threading.Lock()
        self._fd: int | None = None
        self._closed = False
        self._failed = False
        self._dropped = 0
        try:
            if (
                type(max_record_bytes) is not int
                or max_record_bytes <= 0
                or (
                    max_total_bytes is not None
                    and (type(max_total_bytes) is not int or max_total_bytes <= 0)
                )
            ):
                raise ValueError("invalid record limit")
            # The caller provisions this directory, but verify it before
            # creating a file: a symlink or another user's writable directory
            # could redirect or replace the spool between registration and use.
            parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(parent_fd)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022
                ):
                    raise ValueError("unsafe spool directory")
                self._fd = os.open(
                    path.name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=parent_fd,
                )
                # The sweeper can delete only a spool that no writer is using.
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                # A durable file also needs its directory entry on disk.
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        except Exception:
            if self._fd is not None:
                with contextlib.suppress(OSError):
                    os.close(self._fd)
                self._fd = None
            self._failed = True

    def append(self, record: dict[str, Any]) -> bool:
        """Return whether a record was durably recorded, never raise to caller."""
        with self._lock:
            if self._closed or self._failed or self._fd is None:
                self._dropped += 1
                return False
            try:
                if not isinstance(record, dict):
                    raise ValueError("record must be an object")
                cleaned = self._scrubber.value(record)
                line = (dumps(cleaned) + "\n").encode()
                if len(line) > self._max_record_bytes:
                    raise ValueError("record exceeds limit")
                if (
                    self._max_total_bytes is not None
                    and self._written_bytes + len(line) > self._max_total_bytes
                ):
                    raise ValueError("spool exceeds limit")
            except Exception:
                self._dropped += 1
                return False
            try:
                remaining = memoryview(line)
                while remaining:
                    written = os.write(self._fd, remaining)
                    if written <= 0:
                        raise OSError("spool write made no progress")
                    remaining = remaining[written:]
                os.fsync(self._fd)
                self._written_bytes += len(line)
            except Exception:
                self._failed = True
                self._dropped += 1
                return False
            return True

    def close(self) -> bool:
        """Close the spool and say whether all written bytes remain usable."""
        with self._lock:
            if not self._closed:
                if self._fd is not None:
                    try:
                        os.close(self._fd)
                    except OSError:
                        self._failed = True
                self._closed = True
            return not self._failed

    @property
    def dropped(self) -> int:
        with self._lock:
            return self._dropped
