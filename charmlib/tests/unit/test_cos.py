"""A health file affects charm status independently of supervisor metric ownership."""

import datetime
import json
import pathlib
import sys
from types import ModuleType
from typing import Any

import ops
import pytest
from ops import testing

from charmlibs.seceng.cos import observe_release
from charmlibs.seceng.supervisor_scrape import render
from charmlibs.seceng.systemd import SystemDService


def test_missing_stale_and_fresh_health_do_not_duplicate_native_gauges(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / 'worker-health.json'

    class Provider(ops.Object):
        def __init__(self, charm: ops.CharmBase, **kwargs: Any) -> None:
            super().__init__(charm, 'fixture-provider')

    library = ModuleType('fixture')
    monkeypatch.setattr(library, 'COSAgentProvider', Provider, raising=False)
    monkeypatch.setattr(library, 'LIBAPI', 0, raising=False)
    monkeypatch.setattr(library, 'LIBPATCH', 27, raising=False)
    monkeypatch.setitem(sys.modules, 'charms.grafana_agent.v0.cos_agent', library)

    class Charm(ops.CharmBase):
        def __init__(self, framework: ops.Framework) -> None:
            super().__init__(framework)
            self.cos_agent = observe_release(
                self,
                root=tmp_path,
                service=SystemDService('fixture-health'),
                worker='fixture',
                endpoints=[],
                health_file=path,
            )

    ctx = testing.Context(Charm, meta={'name': 'fixture', 'provides': {'cos-agent': {'interface': 'cos_agent'}}})

    def status() -> object:
        return ctx.run(ctx.on.collect_unit_status(), testing.State()).unit_status

    assert isinstance(status(), ops.WaitingStatus)
    report = {
        'schema_version': 'vmp.worker-health.v1',
        'updated_at': '2000-01-01T00:00:00Z',
        'preflight_ok': True,
        'dependencies': {'database': True},
        'task_queues': [],
        'last_polls': {},
    }
    path.write_text(json.dumps(report))
    assert isinstance(status(), ops.WaitingStatus)
    report['updated_at'] = datetime.datetime.now(datetime.UTC).isoformat()
    report['preflight_ok'] = False
    path.write_text(json.dumps(report))
    assert isinstance(status(), ops.BlockedStatus)
    monkeypatch.setattr(SystemDService, 'restart_count', lambda _: 4)
    assert render('vmp', 'fixture', SystemDService('fixture-health'), None).splitlines() == [
        b'# TYPE vmp_worker_restarts_total counter',
        b'vmp_worker_restarts_total{worker="fixture"} 4',
    ]


def test_the_release_status_can_require_every_queue_to_be_polled(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / 'worker-health.json'

    class Provider(ops.Object):
        def __init__(self, charm: ops.CharmBase, **kwargs: Any) -> None:
            super().__init__(charm, 'fixture-provider')

    library = ModuleType('fixture')
    monkeypatch.setattr(library, 'COSAgentProvider', Provider, raising=False)
    monkeypatch.setattr(library, 'LIBAPI', 0, raising=False)
    monkeypatch.setattr(library, 'LIBPATCH', 27, raising=False)
    monkeypatch.setitem(sys.modules, 'charms.grafana_agent.v0.cos_agent', library)
    now = datetime.datetime.now(datetime.UTC)
    path.write_text(
        json.dumps(
            {
                'schema_version': 'vmp.worker-health.v1',
                'updated_at': now.isoformat(),
                'preflight_ok': True,
                'dependencies': {'temporal': True},
                'task_queues': ['a', 'b'],
                'last_polls': {'a': now.isoformat()},
            }
        )
    )

    def status(**options: Any) -> object:
        class Charm(ops.CharmBase):
            def __init__(self, framework: ops.Framework) -> None:
                super().__init__(framework)
                self.cos_agent = observe_release(
                    self,
                    root=tmp_path,
                    service=SystemDService('fixture-health'),
                    worker='fixture',
                    endpoints=[],
                    health_file=path,
                    **options,
                )

        ctx = testing.Context(Charm, meta={'name': 'fixture', 'provides': {'cos-agent': {'interface': 'cos_agent'}}})
        return ctx.run(ctx.on.collect_unit_status(), testing.State()).unit_status

    # Queue b never polled: ready is not working.
    assert status(progress_max_age=datetime.timedelta(minutes=10)) == testing.WaitingStatus(
        'worker has not polled its queues'
    )
    assert isinstance(status(), ops.UnknownStatus)


def test_a_charm_that_leaves_the_relay_module_out_of_its_pack_still_registers(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Most charms prime charmlibs/seceng/relay.py out: COS must not import it for them."""
    import importlib

    class Provider(ops.Object):
        def __init__(self, charm: ops.CharmBase, **kwargs: Any) -> None:
            super().__init__(charm, 'fixture-provider')

    library = ModuleType('fixture')
    monkeypatch.setattr(library, 'COSAgentProvider', Provider, raising=False)
    monkeypatch.setattr(library, 'LIBAPI', 0, raising=False)
    monkeypatch.setattr(library, 'LIBPATCH', 27, raising=False)
    monkeypatch.setitem(sys.modules, 'charms.grafana_agent.v0.cos_agent', library)
    # As if the pack left the module out: importing it fails.
    monkeypatch.setitem(sys.modules, 'charmlibs.seceng.relay', None)
    monkeypatch.delitem(sys.modules, 'charmlibs.seceng.cos')
    cos = importlib.import_module('charmlibs.seceng.cos')

    class Charm(ops.CharmBase):
        def __init__(self, framework: ops.Framework) -> None:
            super().__init__(framework)
            self.cos_agent = cos.observe_release(
                self, root=tmp_path, service=SystemDService('fixture-mirror'), worker=None, endpoints=[]
            )

    ctx = testing.Context(Charm, meta={'name': 'fixture', 'provides': {'cos-agent': {'interface': 'cos_agent'}}})
    assert isinstance(ctx.run(ctx.on.update_status(), testing.State()).unit_status, ops.UnknownStatus)
