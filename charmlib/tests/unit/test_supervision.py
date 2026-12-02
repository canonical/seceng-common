"""Service provisioning exclusively uses fake unit files and a recording supervisor."""

import pathlib
from unittest.mock import MagicMock

import pytest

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
