"""Read completed relay spools in timestamp order without losing their locks."""

from __future__ import annotations

import fcntl
import os
import re
import stat
import uuid
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from seceng_common.json_codec import loads
from seceng_common.relay.fs import private_directory, private_file
from seceng_common.relay.spool import PREFIX_FIELDS
from seceng_common.transcript.prefix import PrefixDecoder

#: What a cut sandbox's late spool adds to its name: ``<sandbox>.late.jsonl``.
LATE_SUFFIX = ".late"
#: A spool file name, a late spool's included, shared with retention.
SPOOL_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}(?:\.late)?\.jsonl\Z")
_FILE = SPOOL_FILE
_RESERVED = frozenset({"schema_version", "seq", "ts", "record_type"})
JOURNAL_RECORD_TYPES = frozenset(
    {"span_start", "span_end", "llm_call", "tool_result", "decision", "patch"}
)


class SpoolReadError(Exception):
    """A spool cannot safely be merged; its contents are never in the error."""


@dataclass(frozen=True)
class SpoolRecord:
    """A call and its original timestamp, before the transcript assigns seq."""

    timestamp: datetime
    payload: dict[str, Any]
    record_type: str = "llm_call"


class SpoolClaim:
    """A locked set of spools that may be acknowledged after durable registration."""

    def __init__(
        self,
        records: tuple[SpoolRecord, ...],
        step_fd: int,
        entries: list[tuple[str, int, os.stat_result]],
    ) -> None:
        self.records = records
        self._step_fd = step_fd
        self._entries = entries
        self._open = True
        self._acknowledged = False

    def acknowledge(self) -> None:
        """Delete only these unchanged spools after upload and registration succeed.

        The caller is responsible for confirming both operations first. Failure
        may leave some files behind, but never removes an unchecked replacement.
        """
        if not self._open or self._acknowledged:
            raise SpoolReadError("spool claim is no longer active")
        try:
            for name, fd, original in self._entries:
                current = os.stat(name, dir_fd=self._step_fd, follow_symlinks=False)
                opened = os.fstat(fd)
                identity = (
                    original.st_dev,
                    original.st_ino,
                    original.st_size,
                    original.st_mtime_ns,
                )
                if (
                    (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns)
                    != identity
                    or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
                    != identity
                    or not stat.S_ISREG(current.st_mode)
                    or current.st_nlink != 1
                ):
                    raise ValueError
            for name, _fd, original in self._entries:
                current = os.stat(name, dir_fd=self._step_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
                    raise ValueError
                os.unlink(name, dir_fd=self._step_fd)
            os.fsync(self._step_fd)
        except (OSError, ValueError):
            raise SpoolReadError("cannot safely acknowledge relay spools") from None
        self._acknowledged = True

    @property
    def size_bytes(self) -> int:
        return sum(info.st_size for _, _, info in self._entries)


@contextmanager
def claim_spools(
    root: Path,
    step_uid: str,
    names: Sequence[str],
    *,
    max_total_bytes: int,
    max_record_bytes: int,
    record_types: frozenset[str] = frozenset({"llm_call"}),
    durable_prefix: bool = False,
) -> Iterator[SpoolClaim]:
    """Lock complete spools until the caller finishes upload and registration.

    The spool schema is `{"ts": RFC3339, "record_type": "llm_call",
    "payload": {...}}`. A call's ``messages`` may be the delta from an earlier
    call of the same spool (:data:`seceng_common.relay.spool.PREFIX_FIELDS`);
    every history is rebuilt here, and a delta whose prefix is missing makes
    the spool unreadable like any other malformed record.

    The step directory and its spools must belong to the owner of ``root``,
    which no other user may read or write: that is this process for its own
    journal, or the relay's service user for a relay spool read by the worker.
    The caller must keep this context open until its merged transcript is
    durably uploaded and registered. Acknowledgment is explicit, so an
    unsuccessful merge remains retryable.

    With ``durable_prefix``, a spool whose writer stopped midway (it died, or
    its spool failed) yields every complete record before a final partial
    line instead of nothing: a writer appends whole lines in order, so only
    the last one can be partial. A spool a writer still holds is refused
    either way.
    """
    if (
        type(max_total_bytes) is not int
        or type(max_record_bytes) is not int
        or max_total_bytes <= 0
        or max_record_bytes <= 0
        or not isinstance(record_types, frozenset)
        or not record_types
        or not record_types <= JOURNAL_RECORD_TYPES
    ):
        raise SpoolReadError("invalid spool bounds")
    try:
        if str(uuid.UUID(step_uid)) != step_uid:
            raise ValueError
        if (
            isinstance(names, (str, bytes))
            or len(names) != len(set(names))
            or any(not isinstance(name, str) or not _FILE.fullmatch(name) for name in names)
        ):
            raise ValueError
    except (TypeError, ValueError):
        raise SpoolReadError("invalid spool identity") from None

    with ExitStack() as stack:
        try:
            root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, root_fd)
            owner = os.fstat(root_fd).st_uid
            if owner != os.geteuid() and os.geteuid() != 0:
                raise ValueError
            if not private_directory(os.fstat(root_fd), owner):
                raise ValueError
            step_fd = os.open(
                step_uid, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd
            )
            stack.callback(os.close, step_fd)
            if not private_directory(os.fstat(step_fd), owner):
                raise ValueError

            records: list[tuple[datetime, str, int, str, dict[str, Any]]] = []
            entries: list[tuple[str, int, os.stat_result]] = []
            total = 0
            read_total = 0
            for name in sorted(names):
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=step_fd)
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                if not private_file(info, owner):
                    raise ValueError
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                current = os.stat(name, dir_fd=step_fd, follow_symlinks=False)
                if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                    raise ValueError
                total += info.st_size
                if total > max_total_bytes:
                    raise ValueError
                decoder = PrefixDecoder()
                with os.fdopen(os.dup(fd), "rb") as stream:
                    line_no = 0
                    while line := stream.readline(max_record_bytes + 1):
                        read_total += len(line)
                        if read_total > max_total_bytes:
                            raise ValueError
                        if (
                            durable_prefix
                            and not line.endswith(b"\n")
                            and len(line) <= max_record_bytes
                        ):
                            # The writer stopped inside this, its last record.
                            break
                        if len(line) > max_record_bytes or not line.endswith(b"\n"):
                            raise ValueError
                        item = loads(line)
                        if (
                            not isinstance(item, dict)
                            or set(item) != {"ts", "record_type", "payload"}
                            or item["record_type"] not in record_types
                            or not isinstance(item["ts"], str)
                            or not isinstance(item["payload"], dict)
                            or _RESERVED.intersection(item["payload"])
                        ):
                            raise ValueError
                        timestamp = datetime.fromisoformat(item["ts"])
                        if timestamp.utcoffset() is None:
                            raise ValueError
                        _rebuild_history(decoder, item["payload"])
                        records.append(
                            (
                                timestamp.astimezone(UTC),
                                name,
                                line_no,
                                item["record_type"],
                                item["payload"],
                            )
                        )
                        line_no += 1
                after = os.fstat(fd)
                if (info.st_size, info.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    raise ValueError
                entries.append((name, fd, after))
        except (OSError, ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
            raise SpoolReadError("cannot safely read completed relay spools") from None
        records.sort(key=lambda item: (item[0], item[1], item[2]))
        claim = SpoolClaim(
            tuple(
                SpoolRecord(timestamp, payload, kind) for timestamp, _, _, kind, payload in records
            ),
            step_fd,
            entries,
        )
        try:
            yield claim
        finally:
            claim._open = False


def _rebuild_history(decoder: PrefixDecoder, payload: dict[str, Any]) -> None:
    """Replace a delta history with the full one; raise if its prefix is missing."""
    if not any(field in payload for field in PREFIX_FIELDS):
        return
    seq, prefix_seq, prefix_len = (payload.pop(field, None) for field in PREFIX_FIELDS)
    payload["messages"] = decoder.decode(
        {
            "conversation": payload.get("conversation"),
            "seq": seq,
            "prefix_seq": prefix_seq,
            "prefix_len": prefix_len,
            "messages": payload.get("messages"),
        }
    )


@contextmanager
def read_spools(
    root: Path,
    step_uid: str,
    names: Sequence[str],
    *,
    max_total_bytes: int,
    max_record_bytes: int,
) -> Iterator[tuple[SpoolRecord, ...]]:
    """Read spools under shared locks without acknowledging or deleting them."""
    with claim_spools(
        root, step_uid, names, max_total_bytes=max_total_bytes, max_record_bytes=max_record_bytes
    ) as claim:
        yield claim.records
