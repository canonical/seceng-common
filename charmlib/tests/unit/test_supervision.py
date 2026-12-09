"""Service provisioning exclusively uses fake unit files and a recording supervisor."""

import pathlib
from unittest.mock import MagicMock

import pytest

from conftest import FakeSubprocess

from charmlibs.seceng import supervision


def test_socket_lifecycle_and_stable_target(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = object.__new__(supervision.SupervisorMetrics)
    target._root = tmp_path
    target._service = 'synthetic'
    target._basename = 'synthetic-supervision'
    target._enabled = True
    target._worker = 'fixture-worker'
    target._relay_socket = None
    target.directory.mkdir(parents=True)
    (target.directory / 'catalog.json').write_text('{"namespace":"fleet"}')
    units = tmp_path / 'units'
    units.mkdir()
    monkeypatch.setattr(supervision, '_UNIT_DIR', units)
    monkeypatch.setattr(supervision, '_write', lambda path, data: path.write_text(data))
    systemctl = MagicMock(return_value=0)
    monkeypatch.setattr(supervision, '_ctl', systemctl)
    assert target.scrape_jobs() == []
    target._enable('fleet')
    jobs = target.scrape_jobs()
    assert jobs and '127.0.0.1:' in jobs[0]['static_configs'][0]['targets'][0]
    template = target._template.read_text()
    assert 'StandardInput=socket' in template and 'NoNewPrivileges=yes' in template
    assert 'Accept=yes' in target._socket.read_text()
    systemctl.reset_mock()
    target._enable('fleet')
    systemctl.assert_called_once_with('is-active', '--quiet', 'synthetic-supervision.socket', check=False)
    target._relay_socket = pathlib.Path('/run/private/relay.sock')
    target._enable('fleet')
    assert target.scrape_jobs() == jobs and str(target._relay_socket) in target._template.read_text()
    target._disable()
    assert target.scrape_jobs() == [] and not list(units.iterdir())
    assert all('synthetic.service' not in call.args for call in systemctl.call_args_list)
    target._socket.write_text('owned by someone else')
    with pytest.raises(ValueError, match='already in use'):
        target._disable()
    assert target._socket.read_text() == 'owned by someone else'


def _target(tmp_path: pathlib.Path) -> supervision.SupervisorMetrics:
    target = object.__new__(supervision.SupervisorMetrics)
    target._root = tmp_path
    target._service = 'synthetic'
    target._basename = 'synthetic-supervision'
    target._enabled = True
    target._worker = 'fixture-worker'
    target._relay_socket = None
    target.directory.mkdir(parents=True)
    return target


def test_an_unreadable_catalog_is_logged_not_silently_unadvertised(
    tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
) -> None:
    target = _target(tmp_path)
    (target.directory / 'catalog.json').write_text('{"namespace":"Not Valid"}')
    with caplog.at_level('WARNING', logger='charmlibs.seceng.supervision'):
        assert target.scrape_jobs() == []
    assert caplog.messages == ['Unit supervision metrics for synthetic are not advertised: ValueError']


def test_systemctl_runs_in_a_clean_environment_and_failures_name_their_class(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_subprocess: FakeSubprocess,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv('PYTHONPATH', '/charm/venv')
    calls = fake_subprocess(lambda argv: 0)
    assert supervision._ctl('daemon-reload') == 0
    assert calls[0].argv == ['/usr/bin/systemctl', 'daemon-reload'] and 'PYTHONPATH' not in calls[0].env
    target = _target(tmp_path)
    model = MagicMock()
    model.relations = {'cos-agent': [object()]}
    monkeypatch.setattr(supervision.SupervisorMetrics, 'model', property(lambda _self: model))
    (target.directory / 'catalog.json').write_text('{"namespace":"fleet"}')
    (tmp_path / 'units').mkdir()
    monkeypatch.setattr(supervision, '_UNIT_DIR', tmp_path / 'units')
    monkeypatch.setattr(supervision, '_write', lambda path, data: path.write_text(data))
    # systemd refuses the reload: the warning names the failure's class.
    fake_subprocess(lambda argv: 1)
    with caplog.at_level('WARNING', logger='charmlibs.seceng.supervision'):
        target._refresh(MagicMock())
    assert caplog.messages == ['Could not reconcile unit supervision metrics for synthetic: SystemDError']
