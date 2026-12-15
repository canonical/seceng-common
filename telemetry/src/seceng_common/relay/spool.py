"""The recording relay's private, durable spool of scrubbed records."""

from __future__ import annotations

import contextlib
import fcntl
import os
import threading
from pathlib import Path
from typing import Any

from seceng_common.json_codec import dumps
from seceng_common.relay.fs import private_directory
from seceng_common.scrubber import Scrubber
from seceng_common.transcript.prefix import PrefixEncoder

#: The payload fields of a call whose history is a delta from an earlier call of
#: the same spool: its sequence, and the call it extends and that call's length.
PREFIX_FIELDS = ("relay_seq", "prefix_seq", "prefix_len")
#: The recent calls of a conversation a new call may extend: a sandbox's
#: sessions share its conversation name, and each must extend its own history.
PREFIX_CANDIDATES = 8


class _WriteFailed(Exception):
    """The file may now hold a partial record."""


class RelaySpool:
    """Append redacted JSONL, synced to disk, without failing a model call.

    Each record is synced as it is appended unless the caller batches: then it
    appends with ``sync=False`` and calls :meth:`sync` once for the batch. A
    failed spool, whether its write or its sync failed, is unusable because a
    record may be partial or lost. The caller must also protect the parent
    directory's ancestors; the final directory itself is checked and opened
    without following a symlink.

    With ``prefix_histories``, a model call's ``messages`` are stored as the
    delta from an earlier call of its conversation (:data:`PREFIX_FIELDS`), so
    a session's spool grows linearly; :func:`seceng_common.relay.merge.claim_spools`
    rebuilds every history. A call becomes a prefix only once it is written,
    so a dropped record never leaves a later one unreadable; a sync failing
    after it fails the whole spool, never one record.
    """

    def __init__(
        self,
        path: Path,
        scrubber: Scrubber,
        *,
        max_record_bytes: int,
        max_total_bytes: int | None = None,
        prefix_histories: bool = False,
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
        self._prefix = (
            PrefixEncoder(None, candidates=PREFIX_CANDIDATES) if prefix_histories else None
        )
        self._seq = 0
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
                if not private_directory(os.fstat(parent_fd)):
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

    def append(self, record: dict[str, Any], *, sync: bool = True) -> bool:
        """Return whether a record was written, and synced unless ``sync`` is false.

        Never raises to the caller.
        """
        with self._lock:
            if self._closed or self._failed or self._fd is None:
                self._dropped += 1
                return False
            try:
                if not isinstance(record, dict):
                    raise ValueError("record must be an object")
                cleaned = self._scrubber.value(record)
                payload = cleaned.get("payload")
                if (
                    self._prefix is not None
                    and cleaned.get("record_type") == "llm_call"
                    and isinstance(payload, dict)
                    and isinstance(payload.get("conversation"), str)
                    and isinstance(payload.get("messages"), list)
                ):
                    self._append_call(self._prefix, cleaned, payload, sync=sync)
                else:
                    self._write(cleaned, sync=sync)
            except _WriteFailed:
                self._failed = True
                self._dropped += 1
                return False
            except Exception:
                self._dropped += 1
                return False
            return True

    def _append_call(
        self, encoder: PrefixEncoder, record: dict[str, Any], payload: dict[str, Any], *, sync: bool
    ) -> None:
        if any(field in payload for field in PREFIX_FIELDS):
            raise ValueError("call already carries prefix fields")
        seq = self._seq
        self._seq += 1

        def persist(encoded: dict[str, Any]) -> None:
            self._write(
                {
                    **record,
                    "payload": {
                        **payload,
                        "messages": encoded["messages"],
                        "relay_seq": seq,
                        "prefix_seq": encoded["prefix_seq"],
                        "prefix_len": encoded["prefix_len"],
                    },
                },
                sync=sync,
            )

        # The scrubbed record is this spool's own and is written at once.
        encoder.encode(payload["conversation"], seq, payload["messages"], persist, owned=True)

    def _write(self, value: dict[str, Any], *, sync: bool) -> None:
        """Write one bounded line, synced if asked.

        Raises ``_WriteFailed`` once bytes may be partial.
        """
        assert self._fd is not None
        line = (dumps(value) + "\n").encode()
        if len(line) > self._max_record_bytes:
            raise ValueError("record exceeds limit")
        if (
            self._max_total_bytes is not None
            and self._written_bytes + len(line) > self._max_total_bytes
        ):
            raise ValueError("spool exceeds limit")
        try:
            remaining = memoryview(line)
            while remaining:
                written = os.write(self._fd, remaining)
                if written <= 0:
                    raise OSError("spool write made no progress")
                remaining = remaining[written:]
            if sync:
                os.fsync(self._fd)
        except Exception as exc:
            raise _WriteFailed from exc
        self._written_bytes += len(line)

    def sync(self) -> bool:
        """Sync every record written so far; a failed sync leaves the spool unusable."""
        with self._lock:
            if self._closed or self._failed or self._fd is None:
                return False
            try:
                os.fsync(self._fd)
            except OSError:
                self._failed = True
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
