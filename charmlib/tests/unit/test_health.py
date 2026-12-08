# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: LGPL-3.0-only

import datetime
import json
import pathlib

import ops
import pytest

from charmlibs.seceng.health import UNCHECKED_POLL_STATUS, status_from_health_file

NOW = datetime.datetime(2026, 11, 18, 12, 0, tzinfo=datetime.UTC)


def _report(**updates: object) -> dict[str, object]:
    return {
        'schema_version': 'vmp.worker-health.v1',
        'updated_at': NOW.isoformat(),
        'preflight_ok': True,
        'dependencies': {'temporal': True, 'vmp_api': True},
        **updates,
    }


def _status(path: pathlib.Path) -> ops.StatusBase:
    return status_from_health_file(path, now=NOW, max_age=datetime.timedelta(minutes=3))


def test_current_ready_and_failed_dependencies(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report()))
    assert isinstance(_status(path), ops.ActiveStatus)
    path.write_text(json.dumps(_report(dependencies={'temporal': False})))
    assert isinstance(_status(path), ops.BlockedStatus)
    path.write_text(json.dumps(_report(preflight_ok=False)))
    assert isinstance(_status(path), ops.BlockedStatus)


def test_unavailable_or_stale_health_does_not_claim_readiness(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    assert isinstance(_status(path), ops.WaitingStatus)
    for updated in ('2026-11-18T11:56:59+00:00', '2026-11-18T12:00:31+00:00', '2026-11-18T12:00:00'):
        path.write_text(json.dumps(_report(updated_at=updated)))
        assert isinstance(_status(path), ops.WaitingStatus)


@pytest.mark.parametrize(
    'contents',
    [
        b'not json',
        json.dumps(_report(preflight_ok='true')).encode(),
        json.dumps(_report(dependencies={'temporal': 1})).encode(),
        json.dumps(_report(schema_version='other')).encode(),
        b'x' * 16385,
    ],
)
def test_malformed_health_is_not_ready_and_does_not_leak_contents(tmp_path: pathlib.Path, contents: bytes) -> None:
    path = tmp_path / 'health.json'
    path.write_bytes(contents)
    status = _status(path)
    assert isinstance(status, ops.WaitingStatus)
    assert status.message == 'worker health is unavailable'


def test_health_file_symlink_is_not_followed(tmp_path: pathlib.Path) -> None:
    target = tmp_path / 'target'
    target.write_text(json.dumps(_report()))
    link = tmp_path / 'link'
    link.symlink_to(target)
    assert isinstance(_status(link), ops.WaitingStatus)


def test_optional_poll_progress_for_continuous_workers(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'

    def status() -> ops.StatusBase:
        return status_from_health_file(
            path, now=NOW, max_age=datetime.timedelta(minutes=3), progress_max_age=datetime.timedelta(minutes=5)
        )

    path.write_text(json.dumps(_report(last_polls={'queue': NOW.isoformat()})))
    assert isinstance(status(), ops.ActiveStatus)
    for polls in ({}, {'queue': None}, {'queue': '2026-11-18T11:54:59+00:00'}):
        path.write_text(json.dumps(_report(last_polls=polls)))
        assert isinstance(status(), ops.WaitingStatus)


def _progress(path: pathlib.Path) -> ops.StatusBase:
    return status_from_health_file(
        path, now=NOW, max_age=datetime.timedelta(minutes=3), progress_max_age=datetime.timedelta(minutes=5)
    )


@pytest.mark.parametrize(
    'polls',
    [{}, {'queue': None}, {'queue': '2026-11-18T11:00:00+00:00'}],
    ids=['never-polled', 'no-poller', 'stale-poll'],
)
def test_a_queue_whose_pollers_temporal_refused_to_show_is_active_and_says_so(
    tmp_path: pathlib.Path, polls: dict[str, str | None]
) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report(last_polls=polls, unchecked_polls=['queue'])))
    status = _progress(path)
    assert status == ops.ActiveStatus(UNCHECKED_POLL_STATUS)
    assert status.message == 'worker preflight is ready; queue poll unchecked: DescribeTaskQueue denied'


def test_only_the_refused_queue_skips_its_poll_check(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report(last_polls={'other': None}, unchecked_polls=['queue'])))
    assert _progress(path) == ops.WaitingStatus('worker has not polled its queues')
    path.write_text(json.dumps(_report(last_polls={'other': NOW.isoformat()}, unchecked_polls=['queue'])))
    assert _progress(path) == ops.ActiveStatus(UNCHECKED_POLL_STATUS)
    # Dependencies and preflight still decide first.
    path.write_text(json.dumps(_report(unchecked_polls=['queue'], dependencies={'temporal': False})))
    assert isinstance(_progress(path), ops.BlockedStatus)
    # Without the progress check the field changes nothing.
    path.write_text(json.dumps(_report(unchecked_polls=['queue'])))
    assert _status(path) == ops.ActiveStatus('worker preflight is ready')


@pytest.mark.parametrize('unchecked', ['queue', [1], ['q'] * 33, {'queue': True}])
def test_a_malformed_unchecked_list_is_unavailable(tmp_path: pathlib.Path, unchecked: object) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report(last_polls={'queue': NOW.isoformat()}, unchecked_polls=unchecked)))
    assert _progress(path) == ops.WaitingStatus('worker health is unavailable')
