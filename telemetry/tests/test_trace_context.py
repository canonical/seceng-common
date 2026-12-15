"""Only valid content-free context may be forwarded in HTTP headers."""

import pytest

from seceng_common.trace_context import valid_traceparent

_VALID = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"


@pytest.mark.parametrize(
    "value",
    [
        None,
        1,
        "",
        "x" * 1000,
        _VALID + "\r\nInjected: secret",
        _VALID.upper(),
        "00-" + "0" * 32 + "-" + "1" * 16 + "-01",
        "00-" + "1" * 32 + "-" + "0" * 16 + "-01",
        "ff-" + "1" * 32 + "-" + "2" * 16 + "-01",
    ],
)
def test_invalid_context_is_ignored(value):
    assert valid_traceparent(value) is None


def test_valid_context_is_preserved():
    assert valid_traceparent(_VALID) == _VALID
