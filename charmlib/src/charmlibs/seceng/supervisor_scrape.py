# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: LGPL-3.0-only
"""Serve one aggregate-only HTTP request from a systemd Accept=yes socket."""

from __future__ import annotations

import json
import pathlib
import re
import socket
import sys
import typing

if __name__ == '__main__' and not __package__:
    # Classic and uv charm packs place their dependencies in different directories.
    # The script and this import root belong to the same installed charm library.
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
    __package__ = 'charmlibs.seceng'

from .systemd import SystemDError, SystemDService

_OUTCOMES = ('success', 'upstream_error', 'transport_error', 'refused')


def _count(value: object) -> typing.TypeGuard[int]:
    return type(value) is int and 0 <= value <= 2**63 - 1


def _request(path: str, message: bytes) -> dict[str, typing.Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(1)
        client.connect(path)
        client.sendall(message)
        with client.makefile('rb') as stream:
            line = stream.readline(1025)
    if len(line) > 1024 or not line.endswith(b'\n'):
        raise ValueError('invalid sample')
    result = json.loads(line)
    if not isinstance(result, dict) or result.get('ok') is not True:
        raise ValueError('invalid sample')
    return result


def _relay_snapshot(path: str) -> tuple[dict[str, int], int | None]:
    result = _request(path, b'{"op":"metrics"}\n')
    if set(result) != {'ok', 'calls', 'unclaimed'}:
        raise ValueError('invalid sample')
    calls, unclaimed = result['calls'], result['unclaimed']
    if (
        not isinstance(calls, dict)
        or set(calls) != set(_OUTCOMES)
        or not all(_count(v) for v in calls.values())
        or (unclaimed is not None and not _count(unclaimed))
    ):
        raise ValueError('invalid sample')
    return calls, unclaimed


#: The relay's load counters (its ``load`` op), each rendered as ``relay_<name>_total``.
_LOAD = ('parse_fallbacks', 'body_timeouts', 'listener_refusals', 'stream_fallbacks')


def _relay_load(path: str) -> dict[str, int]:
    """Return what the relay's host budget shed or degraded; raise for a relay without the op."""
    result = _request(path, b'{"op":"load"}\n')
    if set(result) != {'ok', *_LOAD} or not all(_count(result[name]) for name in _LOAD):
        raise ValueError('invalid sample')
    return {name: result[name] for name in _LOAD}


def _relay_exports(path: str) -> dict[str, typing.Any]:
    """Return the relay's export counts; raise when a relay does not answer them."""
    result = _request(path, b'{"op":"export_diagnostics"}\n')
    if set(result) != {'ok', 'otlp', 'heartbeat', 'log_fields_dropped'}:
        raise ValueError('invalid sample')
    return result


def render(namespace: str, worker: str, service: SystemDService, relay: str | None) -> bytes:
    """Collect only the configured service and relay independently."""
    if not re.fullmatch(r'[a-z][a-z0-9_]{0,31}', namespace) or not re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,99}', worker):
        raise ValueError('invalid metric identity')
    label = f'worker="{worker}"'
    samples: list[str] = []

    def metric(name: str, kind: str, rows: list[tuple[str, int]]) -> None:
        full = f'{namespace}_{name}'
        samples.append(f'# TYPE {full} {kind}')
        samples.extend(f'{full}{{{labels}}} {value}' for labels, value in rows)

    try:
        restarts = service.restart_count()
    except SystemDError:
        pass
    else:
        metric('worker_restarts_total', 'counter', [(label, restarts)])
    if relay is not None:
        try:
            calls, unclaimed = _relay_snapshot(relay)
        except (OSError, ValueError, RecursionError):
            metric('relay_up', 'gauge', [(label, 0)])
        else:
            metric('relay_up', 'gauge', [(label, 1)])
            metric(
                'relay_calls_total', 'counter', [(f'{label},status="{status}"', calls[status]) for status in _OUTCOMES]
            )
            metric('relay_refused_total', 'counter', [(label, calls['refused'])])
            if unclaimed is not None:
                metric('relay_unclaimed_spools', 'gauge', [(label, unclaimed)])
            try:
                load = _relay_load(relay)
            except (OSError, ValueError, RecursionError):
                # A release before the op: its samples are simply absent.
                pass
            else:
                for name in _LOAD:
                    metric(f'relay_{name}_total', 'counter', [(label, load[name])])
            try:
                result = _relay_exports(relay)
            except (OSError, ValueError, RecursionError):
                pass
            else:
                for index, outcome in enumerate(('sent', 'dropped')):
                    rows = []
                    for exporter in ('otlp', 'heartbeat'):
                        pair = result.get(exporter)
                        if isinstance(pair, list) and len(pair) == 2 and all(map(_count, pair)):
                            rows.append((f'{label},exporter="relay_{exporter}"', pair[index]))
                    if rows:
                        metric(f'telemetry_export_{outcome}_total', 'counter', rows)
                dropped = result.get('log_fields_dropped')
                if _count(dropped):
                    metric('log_fields_dropped_total', 'counter', [(f'{label},component="seceng-relay"', dropped)])
    return ('\n'.join(samples) + '\n').encode('ascii')


def respond(
    reader: typing.BinaryIO, writer: typing.BinaryIO, namespace: str, worker: str, unit: str, relay: str | None
) -> None:
    """Read one bounded metrics GET from the accepted socket."""
    budget = 8192
    request = reader.readline(budget + 1)
    valid = request in (b'GET /metrics HTTP/1.0\r\n', b'GET /metrics HTTP/1.1\r\n')
    budget -= len(request)
    while budget > 0 and valid:
        line = reader.readline(budget + 1)
        budget -= len(line)
        if line == b'\r\n':
            break
        if not line or not line.endswith(b'\r\n'):
            valid = False
    else:
        valid = False
    body = render(namespace, worker, SystemDService(unit), relay) if valid else b''
    status = '200 OK' if valid else '404 Not Found'
    headers = (
        f'HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\n'
        f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n'
    )
    writer.write(headers.encode('ascii') + body)
    writer.flush()


if __name__ == '__main__':
    namespace, worker, unit, *socket_path = sys.argv[1:]
    respond(sys.stdin.buffer, sys.stdout.buffer, namespace, worker, unit, socket_path[0] if socket_path else None)
