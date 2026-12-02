"""JSON numbers keep their wire precision without relaxing validity."""

import json
from decimal import Decimal

import pytest

from seceng_common.json_codec import dumps


def test_nested_decimals_are_json_numbers():
    encoded = dumps({"price": [Decimal("0.00000000123456789"), Decimal("-1E+10")]})
    assert json.loads(encoded, parse_float=Decimal)["price"] == [
        Decimal("0.00000000123456789"),
        Decimal("-1E+10"),
    ]
    assert '"0.00000000123456789"' not in encoded


@pytest.mark.parametrize("value", [Decimal("NaN"), Decimal("Infinity"), float("nan"), {1: 2}])
def test_non_json_values_are_refused(value):
    with pytest.raises((ValueError, TypeError)):
        dumps(value)


def test_decimal_subclass_cannot_inject_json():
    class UntrustedDecimal(Decimal):
        def __str__(self):
            return '1,"injected":true'

    with pytest.raises(TypeError):
        dumps({"cost": UntrustedDecimal("1")})
