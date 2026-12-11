import socket
from urllib.request import urlopen

from seceng_common.temporal_runtime import create_temporal_runtime
from seceng_common.worker_metrics import WorkerHealthMetrics


def test_native_worker_scrape_projects_only_configured_labels_and_real_polls():
    metrics = WorkerHealthMetrics(
        worker="fixture", version="1.2", queues=["work", "idle"], dependencies=["temporal", "s3"]
    )
    snapshot = {
        "worker": "fixture",
        "task_queues": ["work", "idle", "private-queue"],
        "preflight_ok": False,
        "last_polls": {
            "work": "2026-01-01T00:00:00Z",
            "idle": None,
            "private-queue": "2026-01-01T00:00:00Z",
        },
        "dependencies": {"temporal": True, "s3": False, "private-dependency": True},
        "unit": "private-unit",
        "version": "private-version",
        "step_uid": "private-step",
        "prompt": "private-prompt",
    }
    metrics.observe(snapshot)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    runtime = create_temporal_runtime(port)
    metrics.attach_temporal(runtime)
    metrics.attach_temporal(runtime)
    metrics.observe(
        {**snapshot, "preflight_ok": True, "last_polls": {"work": None, "idle": "unknown"}}
    )
    with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as response:
        scrape = response.read().decode()
    samples = {line for line in scrape.splitlines() if line.startswith("vmp_worker_")}
    # Ready means what VMP's series means: preflight and every dependency, and s3 is down.
    assert samples == {
        'vmp_worker_info{version="1.2",worker="fixture"} 1',
        'vmp_worker_preflight_ok{queue="idle",worker="fixture"} 0',
        'vmp_worker_preflight_ok{queue="work",worker="fixture"} 0',
        'vmp_worker_last_poll_timestamp{queue="work",worker="fixture"} 1767225600',
        'vmp_worker_dependency_ready{dependency="s3",worker="fixture"} 0',
        'vmp_worker_dependency_ready{dependency="temporal",worker="fixture"} 1',
    }
    assert "private" not in metrics.prometheus_text()


def test_timer_preflight_has_an_empty_queue_and_never_a_poll():
    metrics = WorkerHealthMetrics(worker="sync", version=None, queues=[], dependencies=["database"])
    metrics.observe({"preflight_ok": False, "task_queues": [], "dependencies": {"database": True}})
    assert 'vmp_worker_preflight_ok{worker="sync",queue=""} 0' in metrics.prometheus_text()
    assert "vmp_worker_info" not in metrics.prometheus_text()
    assert "last_poll" not in metrics.prometheus_text()


def test_a_failing_meter_is_logged_once_and_never_raised(caplog):
    metrics = WorkerHealthMetrics(worker="fixture", version=None, queues=["q"], dependencies=[])

    class Broken:
        def set(self, *_args):
            raise RuntimeError("meter down")

    metrics._gauges = {name: Broken() for name in ("vmp_worker_preflight_ok",)}
    with caplog.at_level("WARNING", logger="seceng_common.worker_metrics"):
        for _ in range(3):
            metrics.observe({"preflight_ok": True, "task_queues": ["q"]})
    assert caplog.messages == ["Worker health metrics could not be updated"]
