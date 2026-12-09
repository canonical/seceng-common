"""Encode and reconstruct transcript request histories by shared prefix."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from copy import deepcopy
from threading import Lock
from typing import Any

from seceng_common.scrubber import Scrubber


class PrefixEncoder:
    """Encode histories only after redaction; one prior history per conversation.

    The encoder owns the scrubbing of the conversation name and the messages:
    callers pass them raw, so two names that redact alike are told apart by the
    raw name's digest. ``cut``, if given, is applied to the scrubbed messages.
    """

    def __init__(self, scrubber: Scrubber, *, cut: Callable[[Any], Any] | None = None) -> None:
        self._scrubber = scrubber
        self._cut = cut
        self._previous: dict[str, tuple[int, list[Any]]] = {}
        self._identities: dict[str, bytes] = {}
        self._last_seq = -1
        self._lock = Lock()

    def encode(
        self,
        conversation: str,
        seq: int,
        messages: list[Any],
        persist: Callable[[dict[str, Any]], None],
    ) -> dict[str, Any]:
        """Persist the encoded record before making it a future prefix."""
        if type(seq) is not int or seq < 0:
            raise ValueError("sequence must be a nonnegative integer")
        if not isinstance(conversation, str) or not isinstance(messages, list):
            raise ValueError("conversation must be a string and messages must be a list")
        with self._lock:
            if seq <= self._last_seq:
                raise ValueError("sequence must increase across the transcript")
            name = self._scrubber.text(conversation)
            identity = hashlib.sha256(conversation.encode("utf-8")).digest()
            if name in self._identities and self._identities[name] != identity:
                raise ValueError("conversation identifiers collide after redaction")
            clean = self._scrubber.value(messages)
            if self._cut is not None:
                clean = self._cut(clean)
            previous = self._previous.get(name)
            prefix_seq = None
            prefix_len = 0
            if previous is not None:
                old_seq, old_messages = previous
                if seq <= old_seq:
                    raise ValueError("sequence must increase within a conversation")
                if (
                    old_messages
                    and len(clean) >= len(old_messages)
                    and clean[: len(old_messages)] == old_messages
                ):
                    prefix_seq = old_seq
                    prefix_len = len(old_messages)
            record = {
                "conversation": name,
                "seq": seq,
                "prefix_seq": prefix_seq,
                "prefix_len": prefix_len,
                "messages": deepcopy(clean[prefix_len:]),
            }
            # A dropped record cannot become a reference: readers could never
            # reconstruct a later request pointing at it.
            persist(deepcopy(record))
            self._previous[name] = (seq, deepcopy(clean))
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
