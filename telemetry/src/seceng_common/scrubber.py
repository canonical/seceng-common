"""Local prototype for the shared SE175 secret scrubber."""

from __future__ import annotations

import re
from collections.abc import Iterable
from decimal import Decimal
from threading import RLock
from typing import Any
from urllib.parse import quote, quote_plus

REDACTED = "[redacted]"
_SENSITIVE_KEY = re.compile(
    r"(?i)(?:^|[_-])(?:api[_-]?key|access[_-]?key|private[_-]?key|"
    r"authorization|password|passwd|secret|credential|token|dsn|cookie|set[_-]?cookie|"
    r"session[_-]?id)(?:$|[_-])"
)
_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_RAW_AUTH_HEADER = re.compile(r"(?im)(^[ \t]*authorization[ \t]*:[ \t]*)[^\r\n]*")
_RAW_COOKIE_HEADER = re.compile(r"(?im)(^[ \t]*(?:set-)?cookie[ \t]*:[ \t]*)[^\r\n]*")
_AUTH_HEADER = re.compile(
    r"(?i)(authorization[\"']?\s*[=:]\s*)"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\r\n}]+)"
)
_COOKIE_HEADER = re.compile(
    r"(?i)((?:set-)?cookie[\"']?\s*[=:]\s*)"
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\r\n}]+)"
)
_AUTH = re.compile(r"(?i)\b(bearer|basic|digest)(\s+)([\"']?)([^\s,;\"']+)")
_QUOTED_ASSIGNMENT = re.compile(
    r"(?i)(api[_-]?key|access[_-]?key|private[_-]?key|password|passwd|secret|credential|token|dsn)"
    r"([\"']?\s*[=:]\s*)([\"'])(?:\\.|(?!\3)[^\\])*\3"
)
_ASSIGNMENT = re.compile(
    r"(?i)(api[_-]?key|access[_-]?key|private[_-]?key|authorization|password|passwd|secret|credential|"
    r"token|dsn)([\"']?\s*[=:]\s*[\"']?)([^\s,;\"'&}]+)"
)
_SPACED_SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?key|private[_-]?key|password|passwd|secret|credential|token|dsn)(\s+)"
    r"(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{8,}"
)
_URL_USERINFO_TAIL = re.compile(r"://[^/@\s]+@")
_TOKEN_SHAPE = re.compile(
    r"\b(?:sk-or-v1-[A-Za-z0-9_-]+|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]+|"
    r"github_pat_[A-Za-z0-9_]+|glpat-[A-Za-z0-9_-]+|(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)


def _sensitive_key(key: str, value: Any) -> bool:
    normalised = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()
    if normalised == "token_usage":
        return value is not None and not isinstance(value, dict)
    if normalised in {
        "token_count",
        "input_token_count",
        "output_token_count",
        "total_token_count",
        "token_limit",
        "token_budget",
    }:
        return value is not None and (
            isinstance(value, bool) or not isinstance(value, (int, float))
        )
    return bool(_SENSITIVE_KEY.search(normalised))


def _redact_header(match: re.Match[str]) -> str:
    prefix = match.group(1)
    value = match.group(0)[len(prefix) :]
    if value[:1] in ('"', "'"):
        return f"{prefix}{value[0]}{REDACTED}{value[0]}"
    return f"{prefix}{REDACTED}"


def _scheme_letter(char: str) -> bool:
    # Python's Unicode IGNORECASE expands [a-z] by these four characters.
    return "a" <= char <= "z" or "A" <= char <= "Z" or char in "İıſK"


def _scheme_char(char: str) -> bool:
    return _scheme_letter(char) or "0" <= char <= "9" or char in "+.-"


def _redact_url_userinfo(value: str) -> str:
    """Redact URL credentials in linear time, preserving the old regex semantics."""
    parts: list[str] = []
    last = 0
    for match in _URL_USERINFO_TAIL.finditer(value):
        start = match.start()
        while start > last and _scheme_char(value[start - 1]):
            start -= 1
        if not any(_scheme_letter(char) for char in value[start : match.start()]):
            continue
        parts.append(value[last : match.start() + 3])
        parts.append(f"{REDACTED}@")
        last = match.end()
    if not parts:
        return value
    parts.append(value[last:])
    return "".join(parts)


def _auth_value(match: re.Match[str]) -> str:
    scheme, spacing, quote_char, value = match.groups()
    tail = match.string[match.end() :].lower()
    # These common natural-language phrases are not authorization values.
    # Actual header values were already scrubbed, and registered live secrets
    # were removed before this heuristic runs.
    if not quote_char and (
        (scheme.lower() == "bearer" and value.lower() == "of" and tail.startswith(" this "))
        or (scheme.lower() == "basic" and value.lower() == "validation" and tail.startswith(" of "))
    ):
        return match.group(0)
    return f"{scheme}{spacing}{quote_char}{REDACTED}"


def _quoted_assignment(match: re.Match[str]) -> str:
    name, separator, quote_char = match.group(1), match.group(2), match.group(3)
    value = match.group(0)[len(name) + len(separator) + 1 : -1]
    if (
        name.lower() == "token"
        and not separator.startswith(('"', "'"))
        and len(value) == 1
        and not value.isalnum()
    ):
        return match.group(0)
    return f"{name}{separator}{quote_char}{REDACTED}{quote_char}"


def _assignment(match: re.Match[str]) -> str:
    name, separator, value = match.group(1), match.group(2), match.group(3)
    if (
        name.lower() == "token"
        and not separator.startswith(('"', "'"))
        and (value == "0" or (len(value) == 1 and not value.isalnum()))
    ):
        return match.group(0)
    return f"{name}{separator}{REDACTED}"


class Scrubber:
    """Remove known values and common credential shapes before storage."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._lock = RLock()
        self._secrets: tuple[str, ...] = ()
        self._encoded_patterns: dict[str, re.Pattern[str]] = {}
        self.add_secrets(secrets)

    def add_secrets(self, secrets: Iterable[str]) -> None:
        """Register newly obtained secrets before they can enter a record."""
        with self._lock:
            # Credentials can appear in request URLs as percent-encoded values.
            # Register both common encodings before any record can be written.
            variants = set(self._secrets)
            for secret in secrets:
                if secret:
                    variants.update((secret, quote(secret, safe=""), quote_plus(secret, safe="")))
            self._secrets = tuple(sorted(variants, key=len, reverse=True))
            self._encoded_patterns = {}
            for variant in self._secrets:
                if re.search(r"%[0-9a-fA-F]{2}", variant):
                    # URL percent escapes are case-insensitive; ordinary secret
                    # characters remain case-sensitive.
                    pattern = re.sub(
                        r"%([0-9a-fA-F]{2})",
                        lambda match: (
                            "%"
                            + "".join(
                                f"[{char.lower()}{char.upper()}]" if char.isalpha() else char
                                for char in match.group(1)
                            )
                        ),
                        re.escape(variant),
                    )
                    self._encoded_patterns[variant] = re.compile(pattern)

    def scoped(self, secrets: Iterable[str]) -> Scrubber:
        """Add short-lived secrets without retaining them in the shared scrubber."""
        return _ScopedScrubber(self, secrets)

    def literals(self, value: str) -> str:
        """Remove registered credentials and their URL encodings from text."""
        with self._lock:
            secrets = self._secrets
            encoded_patterns = self._encoded_patterns
        for secret in secrets:
            pattern = encoded_patterns.get(secret)
            value = pattern.sub(REDACTED, value) if pattern else value.replace(secret, REDACTED)
        return value

    def text(self, value: str) -> str:
        value = self.literals(value)
        value = _PEM.sub(REDACTED, value)
        value = _RAW_AUTH_HEADER.sub(lambda m: f"{m.group(1)}{REDACTED}", value)
        value = _RAW_COOKIE_HEADER.sub(lambda m: f"{m.group(1)}{REDACTED}", value)
        value = _AUTH_HEADER.sub(_redact_header, value)
        value = _COOKIE_HEADER.sub(_redact_header, value)
        value = _QUOTED_ASSIGNMENT.sub(_quoted_assignment, value)
        value = _AUTH.sub(_auth_value, value)
        value = _ASSIGNMENT.sub(_assignment, value)
        value = _SPACED_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", value)
        value = _redact_url_userinfo(value)
        return _TOKEN_SHAPE.sub(REDACTED, value)

    def value(self, value: Any) -> Any:
        """Recursively scrub strings and secret-named fields without mutating input."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            cleaned = {}
            for key, item in value.items():
                name = str(key)
                redacted_name = self.text(name)
                if redacted_name in cleaned:
                    raise ValueError("dictionary keys collide after redaction")
                cleaned[redacted_name] = (
                    REDACTED if _sensitive_key(name, item) else self.value(item)
                )
            return cleaned
        if isinstance(value, (list, tuple)):
            return [self.value(item) for item in value]
        if value is None or isinstance(value, (bool, int, float, Decimal)):
            return value
        if isinstance(value, bytes):
            return self.text(value.decode("utf-8", errors="replace"))
        return self.text(str(value))


class _ScopedScrubber(Scrubber):
    """Read live shared secrets and retain additional ones only for this scope."""

    def __init__(self, parent: Scrubber, secrets: Iterable[str]) -> None:
        self._parent = parent
        super().__init__(secrets)

    def literals(self, value: str) -> str:
        return super().literals(self._parent.literals(value))
