"""COS registration against the cos_agent library the consumer charms vendor (LIBAPI 0, LIBPATCH 27)."""

import importlib
import json
import pathlib
import sys
import typing

import ops
import pytest
from ops import testing

from charmlibs.seceng import cos
from charmlibs.seceng.supervision import SupervisorMetrics
from charmlibs.seceng.systemd import SystemDService

LIB = pathlib.Path(__file__).parent / 'lib'
META = {
    'name': 'fixture',
    'subordinate': False,
    'provides': {'cos-agent': {'interface': 'cos_agent', 'limit': 1}},
}
_RULE = """groups:
  - name: release
    rules:
      - alert: ReleaseOwnRule
        expr: up == 0
"""
_SUPERVISION_RULE = """groups:
  - name: process-supervision
    rules:
      - alert: VmpRelayDown
        expr: vmp_relay_up == 0
"""


@pytest.fixture
def library(monkeypatch: pytest.MonkeyPatch) -> typing.Any:
    monkeypatch.syspath_prepend(str(LIB))
    for name in [name for name in sys.modules if name == 'charms' or name.startswith('charms.')]:
        monkeypatch.delitem(sys.modules, name)
    module = importlib.import_module('charms.grafana_agent.v0.cos_agent')
    assert (module.LIBAPI, module.LIBPATCH) == (cos.COS_AGENT_LIBAPI, cos.COS_AGENT_MIN_LIBPATCH)
    return module


def _groups(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, **options: typing.Any) -> list[str]:
    """Register a release and return the alert names cos_agent puts in the unit databag."""
    charm_root = tmp_path / 'charm'
    charm_root.mkdir(exist_ok=True)
    monkeypatch.chdir(charm_root)
    monkeypatch.setattr(SupervisorMetrics, '_refresh', lambda self, _event: None)

    class Charm(ops.CharmBase):
        def __init__(self, framework: ops.Framework) -> None:
            super().__init__(framework)
            self.cos_agent = cos.observe_release(
                self, root=tmp_path, service=SystemDService('fixture'), worker=None, **options
            )

    relation = testing.Relation('cos-agent')
    ctx = testing.Context(Charm, meta=META, charm_root=charm_root)
    state = ctx.run(ctx.on.relation_joined(relation), testing.State(relations={relation}))
    output = state.get_relation(relation.id)
    assert isinstance(output, testing.Relation)
    databag = typing.cast(dict[str, str], output.local_unit_data)
    data = json.loads(databag['config'])
    return [rule['alert'] for group in data['metrics_alert_rules']['groups'] for rule in group['rules']]


def test_a_release_without_a_target_advertises_no_alert_rules(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, library: typing.Any
) -> None:
    assert _groups(tmp_path, monkeypatch, endpoints=[]) == []


def test_a_release_with_a_target_keeps_the_providers_generic_rules(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, library: typing.Any
) -> None:
    alerts = _groups(tmp_path, monkeypatch, endpoints=[{'path': '/metrics', 'port': 9000}])
    assert alerts and 'ReleaseOwnRule' not in alerts


def test_supervision_rules_join_the_releases_own_through_the_public_hook(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, library: typing.Any
) -> None:
    rules = tmp_path / 'charm' / 'rules'
    rules.mkdir(parents=True)
    (rules / 'release.rules').write_text(_RULE)
    supervision = tmp_path / 'supervision'
    (supervision / 'alerts').mkdir(parents=True)
    (supervision / 'alerts' / 'supervision.rules').write_text(_SUPERVISION_RULE)
    monkeypatch.setattr(SupervisorMetrics, 'directory', property(lambda self: supervision))
    jobs = [{'job_name': 'supervision', 'static_configs': [{'targets': ['127.0.0.1:9100']}]}]
    monkeypatch.setattr(SupervisorMetrics, 'scrape_jobs', lambda self: jobs)
    alerts = _groups(tmp_path, monkeypatch, endpoints=[], rules=rules)
    assert {'ReleaseOwnRule', 'VmpRelayDown'} <= set(alerts)


def test_an_older_cos_agent_is_refused_with_the_version_it_needs(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, library: typing.Any
) -> None:
    monkeypatch.setattr(library, 'LIBPATCH', 26)
    with pytest.raises(testing.errors.UncaughtCharmError, match='LIBPATCH 27 or later'):
        _groups(tmp_path, monkeypatch, endpoints=[])
