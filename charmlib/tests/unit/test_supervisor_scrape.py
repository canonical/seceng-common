"""Only bounded aggregate state is visible from the unit-local scrape."""

import io

import pytest

from charmlibs.seceng import supervisor_scrape as scrape
from charmlibs.seceng.systemd import SystemDError, SystemDService


def test_relay_trace_export_is_separate_from_relay_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SystemDService, 'restart_count', lambda _: 0)
    calls = dict.fromkeys(scrape._OUTCOMES, 17)
    monkeypatch.setattr(scrape, '_relay_snapshot', lambda _: (calls, None))
    for sample, expected in (([22, 1], True), (None, False), ([3, -1], False)):
        monkeypatch.setattr(scrape, '_request', lambda p, msg: {'ok': True, 'otlp': sample})
        data = scrape.render('vmp', 'worker', SystemDService('test'), '/fixture').decode()
        assert ('vmp_telemetry_export_dropped_total{worker="worker",exporter="relay_otlp"} 1' in data) == expected
        assert ('vmp_telemetry_export_sent_total{worker="worker",exporter="relay_otlp"} 22' in data) == expected
        assert 'vmp_relay_up{worker="worker"} 1' in data


def test_configured_relay_outage_and_supervised_unit_are_independent(monkeypatch: pytest.MonkeyPatch) -> None:
    service = SystemDService('fixture-worker')
    monkeypatch.setattr(SystemDService, 'restart_count', lambda _: 7)
    assert scrape.render('fleet', 'worker', service, None).decode().splitlines() == [
        '# TYPE fleet_worker_restarts_total counter',
        'fleet_worker_restarts_total{worker="worker"} 7',
    ]
    missing = scrape.render('fleet', 'worker', service, '/private/missing-token').decode()
    assert 'fleet_relay_up{worker="worker"} 0' in missing and 'private' not in missing and 'calls' not in missing

    def unavailable(_: SystemDService) -> int:
        raise SystemDError('private')

    monkeypatch.setattr(SystemDService, 'restart_count', unavailable)
    calls = {'success': 3, 'refused': 2, 'upstream_error': 1, 'transport_error': 4}
    monkeypatch.setattr(scrape, '_relay_snapshot', lambda _: (calls, None))
    available = scrape.render('fleet', 'worker', service, '/private/path').decode()
    assert 'fleet_relay_up{worker="worker"} 1' in available and 'restarts' not in available
    assert 'unclaimed' not in available and 'fleet_relay_refused_total{worker="worker"} 2' in available
    assert 'private' not in available


def test_request_cannot_select_a_unit_or_path(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*args: object) -> bytes:
        raise AssertionError('unexpected collection')

    monkeypatch.setattr(scrape, 'render', unexpected)
    for request in (
        b'GET /metrics?unit=secret HTTP/1.1\r\n\r\n',
        b'POST /metrics HTTP/1.0\r\n\r\n',
        b'GET /metrics HTTP/1.0\r\n' + b'x' * 9000,
    ):
        response = io.BytesIO()
        scrape.respond(io.BytesIO(request), response, 'fleet', 'worker', 'actual-unit', None)
        assert response.getvalue().startswith(b'HTTP/1.1 404') and b'secret' not in response.getvalue()


def test_relay_diagnostics_emit_each_family_once_without_worker_health(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SystemDService, 'restart_count', lambda _: 2)
    monkeypatch.setattr(scrape, '_relay_snapshot', lambda _: (dict.fromkeys(scrape._OUTCOMES, 0), None))
    result = {'ok': True, 'otlp': [3, 1], 'heartbeat': [7, 2], 'log_fields_dropped': 4}
    monkeypatch.setattr(scrape, '_request', lambda path, msg: result)
    data = scrape.render('vmp', 'worker', SystemDService('fixture'), '/fixture').decode()
    assert data.count('# TYPE vmp_telemetry_export_sent_total counter') == 1
    assert 'vmp_telemetry_export_sent_total{worker="worker",exporter="relay_heartbeat"} 7\n' in data
    assert 'vmp_telemetry_export_dropped_total{worker="worker",exporter="relay_otlp"} 1\n' in data
    assert 'vmp_log_fields_dropped_total{worker="worker",component="seceng-relay"} 4\n' in data
    assert all(f'worker_{metric}' not in data for metric in ('info', 'preflight_ok', 'last_poll', 'dependency_ready'))
