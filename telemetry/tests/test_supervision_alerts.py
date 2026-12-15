"""The supervision alert rules name the series the unit supervisor emits.

The supervisor prefixes every series with ``catalog.json``'s namespace; the
rules spell the prefix out. A rule whose series nobody emits never fires, so
both are checked against one owner here. ``promtool test rules`` runs the
rules themselves in CI.
"""

import json
import re
from pathlib import Path

TELEMETRY = Path(__file__).resolve().parents[1]
SUPERVISION = TELEMETRY / "cos" / "supervision"
SCRAPE = TELEMETRY.parent / "charmlib" / "src" / "charmlibs" / "seceng" / "supervisor_scrape.py"
_PROMQL_WORDS = frozenset({"floor", "increase", "rate", "sum", "by", "on", "and", "or", "unless"})


def _namespace():
    return json.loads((SUPERVISION / "catalog.json").read_text())["namespace"]


def _emitted():
    """The series the supervisor renders, without their namespace prefix."""
    return set(re.findall(r"""metric\(\s*f?['"]([a-z_{}]+)['"]""", SCRAPE.read_text()))


def _rule_series():
    rules = (SUPERVISION / "alerts" / "supervision.rules").read_text()
    names = set()
    for expr in re.findall(r"^\s*expr:\s*(.+)$", rules, flags=re.MULTILINE):
        expr = re.sub(r"\[[^\]]*\]|\{[^}]*\}", "", expr)
        names |= set(re.findall(r"\b[a-z_][a-z0-9_]*\b", expr)) - _PROMQL_WORDS
    return names


def test_every_rule_names_a_series_the_supervisor_emits_under_the_catalog_namespace():
    prefix = f"{_namespace()}_"
    series = _rule_series()
    assert series, "no rule expressions found"
    emitted = _emitted()
    for name in series:
        assert name.startswith(prefix), f"{name} lacks the catalog namespace {prefix!r}"
        suffix = name[len(prefix) :]
        assert suffix in emitted or any(
            re.fullmatch(pattern.replace("{outcome}", "[a-z]+"), suffix) for pattern in emitted
        ), f"no supervisor series {suffix!r}"


def test_the_rule_tests_feed_the_series_the_rules_read():
    tests = (TELEMETRY / "tests" / "prometheus_supervision.yml").read_text()
    fed = set(re.findall(r"series:\s*'([a-z_][a-z0-9_]*)\{", tests))
    assert fed == _rule_series()


def test_a_namespace_change_the_rules_do_not_follow_is_caught(monkeypatch):
    import pytest

    monkeypatch.setitem(globals(), "_namespace", lambda: "seceng")
    with pytest.raises(AssertionError, match="catalog namespace"):
        test_every_rule_names_a_series_the_supervisor_emits_under_the_catalog_namespace()
