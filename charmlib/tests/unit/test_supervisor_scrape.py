"""Only bounded aggregate state is visible from the unit-local scrape."""

import io
import pathlib
import socket
import threading
import time

import pytest

from charmlibs.seceng import supervisor_scrape as scrape
from charmlibs.seceng.systemd import SystemDError, SystemDService


def test_relay_trace_export_is_separate_from_relay_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SystemDService, 'restart_count', lambda _: 0)
    calls = dict.fromkeys(scrape._OUTCOMES, 17)
    monkeypatch.setattr(scrape, '_relay_snapshot', lambda _: (calls, None))
    for sample, expected in (([22, 1], True), (None, False), ([3, -1], False)):
        answer = {'ok': True, 'otlp': sample, 'heartbeat': None, 'log_fields_dropped': None}
        monkeypatch.setattr(scrape, '_request', lambda p, msg, answer=answer: answer)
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


def test_an_otlp_only_reply_is_no_longer_read_as_export_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """The export_counts fallback is cut: no relay ever shipped with it."""
    monkeypatch.setattr(SystemDService, 'restart_count', lambda _: 0)
    monkeypatch.setattr(scrape, '_relay_snapshot', lambda _: (dict.fromkeys(scrape._OUTCOMES, 0), None))
    sent = []

    def request(path: str, message: bytes) -> dict[str, object]:
        sent.append(message)
        return {'ok': True, 'otlp': [5, 0]}

    monkeypatch.setattr(scrape, '_request', request)
    data = scrape.render('vmp', 'worker', SystemDService('test'), '/fixture').decode()
    assert 'vmp_relay_up{worker="worker"} 1' in data and 'telemetry_export' not in data
    assert sent == [b'{"op":"load"}\n', b'{"op":"export_diagnostics"}\n']


def test_the_relays_load_counters_are_scraped_and_a_relay_without_them_omits_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Calls recorded briefly for want of a slot, bodies late or over a share, streams cut short."""
    monkeypatch.setattr(SystemDService, 'restart_count', lambda _: 0)
    monkeypatch.setattr(scrape, '_relay_snapshot', lambda _: (dict.fromkeys(scrape._OUTCOMES, 0), None))
    load: dict[str, object] = {
        'ok': True,
        'parse_fallbacks': 3,
        'body_timeouts': 2,
        'listener_refusals': 1,
        'stream_fallbacks': 4,
    }
    replies: list[tuple[dict[str, object], bool]] = [
        (load, True),
        ({'ok': True}, False),
        ({**load, 'body_timeouts': -1}, False),
        # A relay from before stream fallbacks were counted: its load is not read.
        ({key: value for key, value in load.items() if key != 'stream_fallbacks'}, False),
    ]
    for reply, expected in replies:

        def request(path: str, message: bytes, reply: dict[str, object] = reply) -> dict[str, object]:
            if message == b'{"op":"load"}\n':
                return reply
            return {'ok': True, 'otlp': None, 'heartbeat': None, 'log_fields_dropped': None}

        monkeypatch.setattr(scrape, '_request', request)
        data = scrape.render('vmp', 'worker', SystemDService('test'), '/fixture').decode()
        assert 'vmp_relay_up{worker="worker"} 1' in data
        assert ('vmp_relay_parse_fallbacks_total{worker="worker"} 3' in data) is expected
        assert ('vmp_relay_body_timeouts_total{worker="worker"} 2' in data) is expected
        assert ('vmp_relay_listener_refusals_total{worker="worker"} 1' in data) is expected
        assert ('vmp_relay_stream_fallbacks_total{worker="worker"} 4' in data) is expected


@pytest.mark.parametrize('behaviour', ['refuses', 'silent', 'garbage', 'absent'])
def test_a_relay_speaking_neither_op_gives_no_relay_metrics_and_never_hangs(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, behaviour: str
) -> None:
    """An older release's own relay on the configured socket."""
    monkeypatch.setattr(SystemDService, 'restart_count', lambda _: 1)
    path = tmp_path / 'r.sock'
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stop = threading.Event()
    if behaviour != 'absent':
        server.bind(str(path))
        server.listen()
        server.settimeout(0.05)

        def serve() -> None:
            while not stop.is_set():
                try:
                    connection, _ = server.accept()
                except TimeoutError:
                    continue
                with connection:
                    connection.recv(1024)
                    if behaviour == 'refuses':
                        connection.sendall(b'{"ok":false,"error":"invalid request"}\n')
                    elif behaviour == 'garbage':
                        connection.sendall(b'HTTP/1.1 400 Bad Request\r\n\r\n')
                    else:
                        stop.wait(3)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
    started = time.monotonic()
    try:
        data = scrape.render('vmp', 'worker', SystemDService('test'), str(path)).decode()
    finally:
        stop.set()
        server.close()
    assert time.monotonic() - started < 3
    assert 'vmp_relay_up{worker="worker"} 0' in data
    assert 'relay_calls' not in data and 'telemetry_export' not in data
    assert 'vmp_worker_restarts_total{worker="worker"} 1' in data
