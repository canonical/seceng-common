"""Encode and reconstruct transcript request histories by shared prefix."""

from __future__ import annotations

import hashlib
from collections import deque
from collections.abc import Callable
from copy import deepcopy
from threading import Lock
from typing import Any

from seceng_common.json_codec import dumps
from seceng_common.scrubber import Scrubber


def _chain(messages: list[Any]) -> list[bytes]:
    """Each prefix's digest: equal digests at a length mean equal histories up to it."""
    chain: list[bytes] = []
    digest = b""
    for message in messages:
        item = hashlib.sha256(dumps(message).encode("utf-8")).digest()
        digest = hashlib.sha256(digest + item).digest()
        chain.append(digest)
    return chain


class PrefixEncoder:
    """Encode histories only after redaction, each as the delta from an earlier call.

    The encoder owns the scrubbing of the conversation name and the messages:
    callers pass them raw, so two names that redact alike are told apart by the
    raw name's digest. ``cut``, if given, is applied to the scrubbed messages.
    Without a scrubber, the persisted record must be scrubbed by its writer.

    A call extends the longest history among the conversation's last
    ``candidates`` calls, so sessions interleaved under one name each still
    deduplicate. Only each call's digest chain is kept, never its history.
    """

    def __init__(
        self,
        scrubber: Scrubber | None,
        *,
        cut: Callable[[Any], Any] | None = None,
        candidates: int = 1,
    ) -> None:
        if type(candidates) is not int or candidates < 1:
            raise ValueError("candidates must be a positive integer")
        self._scrubber = scrubber
        self._cut = cut
        self._candidates = candidates
        self._previous: dict[str, deque[tuple[int, int, bytes]]] = {}
        self._identities: dict[str, bytes] = {}
        self._last_seq = -1
        self._lock = Lock()

    def encode(
        self,
        conversation: str,
        seq: int,
        messages: list[Any],
        persist: Callable[[dict[str, Any]], None],
        *,
        owned: bool = False,
    ) -> dict[str, Any]:
        """Persist the encoded record before making it a future prefix.

        ``owned`` says the caller gives ``messages`` up, and neither keeps nor
        changes what ``persist`` receives: the record is then not copied,
        which saves two copies of a history the size of the parsed request.
        """
        if type(seq) is not int or seq < 0:
            raise ValueError("sequence must be a nonnegative integer")
        if not isinstance(conversation, str) or not isinstance(messages, list):
            raise ValueError("conversation must be a string and messages must be a list")
        with self._lock:
            if seq <= self._last_seq:
                raise ValueError("sequence must increase across the transcript")
            name = conversation if self._scrubber is None else self._scrubber.text(conversation)
            identity = hashlib.sha256(conversation.encode("utf-8")).digest()
            if name in self._identities and self._identities[name] != identity:
                raise ValueError("conversation identifiers collide after redaction")
            clean = messages if self._scrubber is None else self._scrubber.value(messages)
            if self._cut is not None:
                clean = self._cut(clean)
            if not isinstance(clean, list):
                raise ValueError("messages must stay a list")
            chain = _chain(clean)
            previous = self._previous.get(name, deque(maxlen=self._candidates))
            prefix_seq = None
            prefix_len = 0
            for old_seq, old_len, old_digest in previous:
                if seq <= old_seq:
                    raise ValueError("sequence must increase within a conversation")
                if prefix_len < old_len <= len(clean) and chain[old_len - 1] == old_digest:
                    prefix_seq, prefix_len = old_seq, old_len
            record = {
                "conversation": name,
                "seq": seq,
                "prefix_seq": prefix_seq,
                "prefix_len": prefix_len,
                "messages": clean[prefix_len:] if owned else deepcopy(clean[prefix_len:]),
            }
            # A dropped record cannot become a reference: readers could never
            # reconstruct a later request pointing at it.
            persist(record if owned else deepcopy(record))
            if clean:
                previous.append((seq, len(clean), chain[-1]))
            self._previous[name] = previous
            self._identities[name] = identity
            self._last_seq = seq
            return record


class PrefixDecoder:
    """Reconstruct histories and reject invalid or cross-conversation references."""

    def __init__(self) -> None:
        # Store each delta once. Keeping a complete copy for every call would
        # make a long tool loop consume quadratic memory.
        self._seen: dict[tuple[str, int], tuple[int | None, int, list[Any]]] = {}
        self._sequences: set[int] = set()
        self._last_seq = -1

    def decode(self, record: dict[str, Any]) -> list[Any]:
        name, seq = record.get("conversation"), record.get("seq")
        prefix_seq, prefix_len, messages = (
            record.get("prefix_seq"),
            record.get("prefix_len"),
            record.get("messages"),
        )
        if not isinstance(name, str) or type(seq) is not int or seq < 0:
            raise ValueError("invalid conversation or sequence")
        if type(prefix_len) is not int or prefix_len < 0 or not isinstance(messages, list):
            raise ValueError("invalid prefix length or messages")
        key = (name, seq)
        if seq in self._sequences:
            raise ValueError("duplicate sequence")
        if seq <= self._last_seq:
            raise ValueError("sequence is out of order")
        if prefix_seq is None:
            if prefix_len != 0:
                raise ValueError("prefix length without a previous call")
            parent = None
        else:
            if type(prefix_seq) is not int or prefix_seq >= seq:
                raise ValueError("invalid prefix sequence")
            prior = self._seen.get((name, prefix_seq))
            if prior is None or prior[1] != prefix_len:
                raise ValueError("missing or inconsistent prefix")
            parent = prefix_seq
        self._seen[key] = (parent, prefix_len + len(messages), deepcopy(messages))
        self._sequences.add(seq)
        self._last_seq = seq
        pieces: list[list[Any]] = []
        cursor: int | None = seq
        while cursor is not None:
            cursor, _, suffix = self._seen[(name, cursor)]
            pieces.append(suffix)
        return deepcopy([message for piece in reversed(pieces) for message in piece])
