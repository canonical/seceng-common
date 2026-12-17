"""The one grammar for names the health file, heartbeat, metrics and logs carry."""

from __future__ import annotations

import re

#: A queue, worker, dependency or error-class name. VMP's heartbeat ``Name``
#: (``[A-Za-z0-9_.:/+-]{1,100}``) accepts every value this does.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/+-]{0,99}\Z")
#: A Python exception class name, as logs, spans and Sentry report it.
ERROR_CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,99}\Z")
#: A relay registration's role, conversation or key name.
ATTRIBUTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,99}\Z")
#: The model key's name a relay records on every call (``OPENROUTER_KEY_NAME``).
#: VMP stores it as a key usage ``KeyName`` (``[A-Za-z0-9_.-]{1,100}``) and as a
#: transcript identity, which starts with a letter or digit: both accept every
#: value this does.
KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
#: What a name that fails its grammar is reported as.
OTHER = "Other"


def name_or_other(value: object) -> str:
    """The value if it is a valid name, else ``Other``: a bad name must not stop a report."""
    return value if isinstance(value, str) and NAME.fullmatch(value) else OTHER


def error_class_name(error: BaseException | type[BaseException]) -> str:
    """An exception's class name as a valid name, else ``Other``."""
    kind = error if isinstance(error, type) else type(error)
    return name_or_other(kind.__name__)
