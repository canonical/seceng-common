# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: LGPL-3.0-only

import datetime
import json
import pathlib

import ops
import pytest

from charmlibs.seceng.health import UNCHECKED_POLL_STATUS, activities_in_flight, status_from_health_file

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

    path.write_text(json.dumps(_report(task_queues=['queue'], last_polls={'queue': NOW.isoformat()})))
    assert isinstance(status(), ops.ActiveStatus)
    for polls in ({}, {'queue': None}, {'queue': '2026-11-18T11:54:59+00:00'}):
        path.write_text(json.dumps(_report(task_queues=['queue'], last_polls=polls)))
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
    path.write_text(json.dumps(_report(task_queues=['queue'], last_polls=polls, unchecked_polls=['queue'])))
    status = _progress(path)
    assert status == ops.ActiveStatus(UNCHECKED_POLL_STATUS)
    assert status.message == 'worker preflight is ready; queue poll unchecked: DescribeTaskQueue denied'


def test_only_the_refused_queue_skips_its_poll_check(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    queues = ['queue', 'other']
    path.write_text(json.dumps(_report(task_queues=queues, last_polls={'other': None}, unchecked_polls=['queue'])))
    assert _progress(path) == ops.WaitingStatus('worker has not polled its queues')
    path.write_text(
        json.dumps(_report(task_queues=queues, last_polls={'other': NOW.isoformat()}, unchecked_polls=['queue']))
    )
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
    path.write_text(
        json.dumps(_report(task_queues=['queue'], last_polls={'queue': NOW.isoformat()}, unchecked_polls=unchecked))
    )
    assert _progress(path) == ops.WaitingStatus('worker health is unavailable')


@pytest.mark.parametrize(
    ('queues', 'polls', 'unchecked'),
    [
        # Two queues served, one polled: the other never polled at all.
        (['a', 'b'], {'a': NOW.isoformat()}, []),
        # One queue unchecked, the other never polled.
        (['a', 'b'], {}, ['a']),
        # An unchecked queue the worker does not serve exempts nothing.
        (['b'], {}, ['a']),
        # A worker that serves no queue has polled nothing.
        ([], {}, []),
    ],
    ids=['one-of-two-polled', 'unchecked-and-never-polled', 'unchecked-elsewhere', 'no-queues'],
)
def test_every_served_queue_must_poll_before_the_unit_is_active(
    tmp_path: pathlib.Path, queues: list[str], polls: dict[str, str], unchecked: list[str]
) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report(task_queues=queues, last_polls=polls, unchecked_polls=unchecked)))
    assert _progress(path) == ops.WaitingStatus('worker has not polled its queues')


def test_a_worker_that_does_not_list_its_queues_is_not_taken_as_working(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report(last_polls={'queue': NOW.isoformat()})))
    assert _progress(path) == ops.WaitingStatus('worker has not reported its queues')
    # Without the progress check, task_queues is not needed.
    assert _status(path) == ops.ActiveStatus('worker preflight is ready')


def test_staleness_follows_the_writers_own_interval(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    eight_minutes_ago = (NOW - datetime.timedelta(minutes=8)).isoformat()
    path.write_text(json.dumps(_report(updated_at=eight_minutes_ago)))
    assert _status(path) == ops.WaitingStatus('worker health is stale')
    # A writer every 5 minutes is current for 15: the fallback 3 minutes no longer decides.
    path.write_text(json.dumps(_report(updated_at=eight_minutes_ago, update_interval_seconds=300)))
    assert isinstance(_status(path), ops.ActiveStatus)
    path.write_text(json.dumps(_report(update_interval_seconds=10, updated_at=eight_minutes_ago)))
    assert _status(path) == ops.WaitingStatus('worker health is stale')
    for invalid in (0, -1, 86401, 1.5, '60', True):
        path.write_text(json.dumps(_report(update_interval_seconds=invalid)))
        assert _status(path) == ops.WaitingStatus('worker health is unavailable')


def test_the_activities_a_draining_worker_runs_are_read_from_a_current_file(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    age = datetime.timedelta(minutes=3)
    assert activities_in_flight(path, max_age=age, now=NOW) is None
    path.write_text(json.dumps(_report(in_flight=2)))
    assert activities_in_flight(path, max_age=age, now=NOW) == 2
    for updates in (
        {'in_flight': -1},
        {'in_flight': True},
        {},
        {'in_flight': 2, 'updated_at': (NOW - 2 * age).isoformat()},
        {'in_flight': 2, 'schema_version': 'other'},
    ):
        path.write_text(json.dumps(_report(**updates)))
        assert activities_in_flight(path, max_age=age, now=NOW) is None
    path.write_text('{')
    assert activities_in_flight(path, max_age=age, now=NOW) is None


def _versioned(
    path: pathlib.Path, version: str | None = 'v0.1.0-rc16', progress: datetime.timedelta | None = None
) -> ops.StatusBase:
    return status_from_health_file(
        path, now=NOW, max_age=datetime.timedelta(minutes=3), progress_max_age=progress, worker_version=version
    )


def test_the_worker_version_leads_every_status(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report()))
    assert _versioned(path) == ops.ActiveStatus('worker v0.1.0-rc16: preflight is ready')
    path.write_text(json.dumps(_report(dependencies={'s3': False, 'temporal': True}, preflight_ok=False)))
    assert _versioned(path) == ops.BlockedStatus('worker v0.1.0-rc16: dependencies are not ready (s3)')
    path.write_text(json.dumps(_report(updated_at=(NOW - datetime.timedelta(hours=1)).isoformat())))
    assert _versioned(path) == ops.WaitingStatus('worker v0.1.0-rc16: health is stale')
    path.write_text('{')
    assert _versioned(path) == ops.WaitingStatus('worker v0.1.0-rc16: health is unavailable')
    progress = datetime.timedelta(minutes=10)
    path.write_text(json.dumps(_report()))
    assert _versioned(path, progress=progress) == ops.WaitingStatus('worker v0.1.0-rc16: has not reported its queues')
    path.write_text(json.dumps(_report(task_queues=['queue'], last_polls={'queue': NOW.isoformat()})))
    assert _versioned(path, progress=progress) == ops.ActiveStatus('worker v0.1.0-rc16: preflight is ready')
    path.write_text(json.dumps(_report(task_queues=['queue'], last_polls={}, unchecked_polls=['queue'])))
    assert _versioned(path, progress=progress) == ops.ActiveStatus(
        'worker v0.1.0-rc16: preflight is ready; queue poll unchecked: DescribeTaskQueue denied'
    )


@pytest.mark.parametrize('version', [None, '', ' v1', 'v1\nblocked', 'v' * 65])
def test_a_missing_or_odd_version_is_left_out(tmp_path: pathlib.Path, version: str | None) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report()))
    assert _versioned(path, version) == ops.ActiveStatus('worker preflight is ready')


def test_a_blocked_unit_names_its_failed_checks_and_nothing_else(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_report(dependencies={'vmp_api': False, 's3': False, 'temporal': True})))
    assert _status(path) == ops.BlockedStatus('worker dependencies are not ready (s3, vmp_api)')
    # A preflight failure with every listed check passing names none.
    path.write_text(json.dumps(_report(preflight_ok=False)))
    assert _status(path) == ops.BlockedStatus('worker dependencies are not ready')
    failed = dict.fromkeys(('a', 'b', 'c', 'd', 'e', 'f'), False)
    path.write_text(json.dumps(_report(dependencies={**failed, 'https://user:pass@host': False})))
    status = _status(path)
    assert status == ops.BlockedStatus('worker dependencies are not ready (a, b, c, d, +3 more)')
    path.write_text(json.dumps(_report(dependencies={'https://user:pass@host': False, 'S3 Bucket': False})))
    assert _status(path) == ops.BlockedStatus('worker dependencies are not ready (other)')


def _old_poll(**updates: object) -> dict[str, object]:
    polled = (NOW - datetime.timedelta(minutes=17)).isoformat()
    return _report(task_queues=['queue'], last_polls={'queue': polled}, **updates)


def test_a_worker_with_every_activity_slot_in_use_is_busy_not_stalled(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    progress = datetime.timedelta(minutes=10)
    # crucible/49 on staging: two activities in two slots, its last poll 17 minutes old.
    path.write_text(json.dumps(_old_poll(in_flight=2, activity_slots=2)))
    assert _versioned(path, progress=progress) == ops.ActiveStatus(
        'worker v0.1.0-rc16: preflight is ready; busy: 2 of 2 activity slots in use'
    )
    # A free slot and no poll: the poller is stuck, not busy.
    path.write_text(json.dumps(_old_poll(in_flight=1, activity_slots=2)))
    assert _versioned(path, progress=progress) == ops.WaitingStatus(
        'worker v0.1.0-rc16: has not polled its queues recently'
    )
    # A worker that does not report its slots is busy with any activity running.
    path.write_text(json.dumps(_old_poll(in_flight=1)))
    assert _progress(path) == ops.ActiveStatus('worker preflight is ready; busy with 1 activity')
    path.write_text(json.dumps(_old_poll(in_flight=0)))
    assert _progress(path) == ops.WaitingStatus('worker has not polled its queues recently')
    path.write_text(json.dumps(_old_poll()))
    assert _progress(path) == ops.WaitingStatus('worker has not polled its queues recently')
    # A queue the busy worker never polled is excused too; a recent poll needs no excuse.
    path.write_text(json.dumps(_report(task_queues=['queue'], last_polls={}, in_flight=2, activity_slots=2)))
    assert _progress(path) == ops.ActiveStatus('worker preflight is ready; busy: 2 of 2 activity slots in use')
    path.write_text(
        json.dumps(_report(task_queues=['queue'], last_polls={'queue': NOW.isoformat()}, in_flight=2, activity_slots=2))
    )
    assert _progress(path) == ops.ActiveStatus('worker preflight is ready')
    # Busy never hides a failed dependency, a poll from the future or an unlisted queue set.
    path.write_text(json.dumps(_old_poll(in_flight=2, activity_slots=2, dependencies={'s3': False})))
    assert _progress(path) == ops.BlockedStatus('worker dependencies are not ready (s3)')
    future = (NOW + datetime.timedelta(minutes=5)).isoformat()
    path.write_text(json.dumps(_report(task_queues=['queue'], last_polls={'queue': future}, in_flight=2)))
    assert _progress(path) == ops.WaitingStatus('worker has not polled its queues recently')
    path.write_text(json.dumps(_report(in_flight=2)))
    assert _progress(path) == ops.WaitingStatus('worker has not reported its queues')


def test_busy_and_unchecked_queues_both_say_so(tmp_path: pathlib.Path) -> None:
    path = tmp_path / 'health.json'
    polled = (NOW - datetime.timedelta(minutes=17)).isoformat()
    path.write_text(
        json.dumps(
            _report(
                task_queues=['queue', 'other'],
                last_polls={'other': polled},
                unchecked_polls=['queue'],
                in_flight=3,
                activity_slots=3,
            )
        )
    )
    assert _progress(path) == ops.ActiveStatus(f'{UNCHECKED_POLL_STATUS}; busy: 3 of 3 activity slots in use')


@pytest.mark.parametrize(
    'counts', [{'in_flight': -1}, {'in_flight': True}, {'in_flight': 1, 'activity_slots': 0}, {'activity_slots': '2'}]
)
def test_a_malformed_activity_count_is_unavailable(tmp_path: pathlib.Path, counts: dict[str, object]) -> None:
    path = tmp_path / 'health.json'
    path.write_text(json.dumps(_old_poll(**{'in_flight': 1, **counts})))
    assert _progress(path) == ops.WaitingStatus('worker health is unavailable')
