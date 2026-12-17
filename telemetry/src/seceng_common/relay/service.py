"""Standalone relay process with explicit local paths and resource limits.

The charm is responsible for provisioning private directories and the
credential environment file, and may run this process as its own service user
for a root worker. This process does not install itself, integrate with LXD,
claim spools, or upload transcripts.
"""

from __future__ import annotations

import logging
import math
import os
import signal
import socket
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING

from seceng_common.health import write_health_file
from seceng_common.heartbeat import HeartbeatReporter
from seceng_common.names import KEY_NAME
from seceng_common.operational_logging import install_operational_logging
from seceng_common.relay.client import RelayClient, RelayClientError
from seceng_common.relay.control import ControlServer
from seceng_common.relay.fs import private_directory
from seceng_common.relay.http import (
    DEFAULT_MEMORY_MAX_BYTES,
    HostBudget,
    SpanFactory,
    host_request_bytes,
)
from seceng_common.relay.registry import CaptureLimits, RelayRegistry
from seceng_common.relay.retention import sweep_unclaimed
from seceng_common.scrubber import Scrubber

if TYPE_CHECKING:
    from seceng_common.tracing import Tracing

logger = logging.getLogger(__name__)


class ServiceConfigError(Exception):
    """Relay configuration is absent or invalid; never includes values.

    ``setting`` names the environment variable at fault, when there is one.
    """

    def __init__(self, message: str, *, setting: str | None = None) -> None:
        super().__init__(message)
        self.setting = setting


#: Every setting :func:`parse_config` checks, and the fixed message an invalid
#: one is logged by: its name, never its value.
INVALID_SETTING_MESSAGES = {
    "OPENROUTER_API_KEY": "relay setting OPENROUTER_API_KEY is invalid",
    "OPENROUTER_KEY_NAME": "relay setting OPENROUTER_KEY_NAME is invalid",
    "SECENG_RELAY_SPOOL_ROOT": "relay setting SECENG_RELAY_SPOOL_ROOT is invalid",
    "SECENG_RELAY_CONTROL_SOCKET": "relay setting SECENG_RELAY_CONTROL_SOCKET is invalid",
    "SECENG_RELAY_ALLOWED_UID": "relay setting SECENG_RELAY_ALLOWED_UID is invalid",
    "SECENG_RELAY_MAX_ACTIVE": "relay setting SECENG_RELAY_MAX_ACTIVE is invalid",
    "SECENG_RELAY_QUEUE_SIZE": "relay setting SECENG_RELAY_QUEUE_SIZE is invalid",
    "SECENG_RELAY_MAX_CHUNK_BYTES": "relay setting SECENG_RELAY_MAX_CHUNK_BYTES is invalid",
    "SECENG_RELAY_MAX_REQUEST_BYTES": "relay setting SECENG_RELAY_MAX_REQUEST_BYTES is invalid",
    "SECENG_RELAY_MAX_RESPONSE_BYTES": "relay setting SECENG_RELAY_MAX_RESPONSE_BYTES is invalid",
    "SECENG_RELAY_MAX_EVENT_BYTES": "relay setting SECENG_RELAY_MAX_EVENT_BYTES is invalid",
    "SECENG_RELAY_MAX_RECORD_BYTES": "relay setting SECENG_RELAY_MAX_RECORD_BYTES is invalid",
    "SECENG_RELAY_MAX_SPOOL_BYTES": "relay setting SECENG_RELAY_MAX_SPOOL_BYTES is invalid",
    "SECENG_RELAY_MAX_REGISTRATIONS": "relay setting SECENG_RELAY_MAX_REGISTRATIONS is invalid",
    "SECENG_RELAY_MAX_CONNECTIONS": "relay setting SECENG_RELAY_MAX_CONNECTIONS is invalid",
    "SECENG_RELAY_MEMORY_MAX_BYTES": "relay setting SECENG_RELAY_MEMORY_MAX_BYTES is invalid",
    "SECENG_RELAY_HEALTH_FILE_ENABLED": "relay setting SECENG_RELAY_HEALTH_FILE_ENABLED is invalid",
    "SECENG_RELAY_DRAIN_SECONDS": "relay setting SECENG_RELAY_DRAIN_SECONDS is invalid",
    "SECENG_RELAY_SWEEP_SECONDS": "relay setting SECENG_RELAY_SWEEP_SECONDS is invalid",
    "SECENG_RELAY_MAX_HOST_CONNECTIONS": (
        "relay setting SECENG_RELAY_MAX_HOST_CONNECTIONS is invalid"
    ),
}


@dataclass(frozen=True)
class ServiceConfig:
    """Validated process settings; the credential is never included in repr."""

    spool_root: Path
    control_path: Path
    allowed_uid: int
    max_registrations: int
    max_connections: int
    drain_timeout: float
    sweep_interval: float
    limits: CaptureLimits
    api_key: str = field(repr=False)
    key_name: str = ""
    trace_endpoint: str | None = None
    health_file: bool = False
    #: Connections and request-body bytes shared by every sandbox's listener. The
    #: bytes derive from the unit's memory limit (``host_request_bytes``).
    max_host_connections: int = 256
    memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES
    max_host_request_bytes: int = 256 * 1024 * 1024


def _integer(env: Mapping[str, str], name: str, *, minimum: int, maximum: int) -> int:
    value = env.get(name, "")
    if not value.isascii() or not value.isdecimal() or len(value) > 12:
        raise ServiceConfigError("invalid relay configuration", setting=name)
    result = int(value)
    if not minimum <= result <= maximum:
        raise ServiceConfigError("invalid relay configuration", setting=name)
    return result


def _optional_integer(
    env: Mapping[str, str], name: str, default: int, *, minimum: int, maximum: int
) -> int:
    if name not in env:
        return default
    return _integer(env, name, minimum=minimum, maximum=maximum)


def _private_directory(path: Path, setting: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if not private_directory(os.fstat(fd)):
                raise ServiceConfigError("unsafe relay directory", setting=setting)
        finally:
            os.close(fd)
    except OSError:
        raise ServiceConfigError("unsafe relay directory", setting=setting) from None


def parse_config(env: Mapping[str, str]) -> ServiceConfig:
    """Parse only explicitly supplied settings, without disclosing values."""
    spool = env.get("SECENG_RELAY_SPOOL_ROOT", "")
    control = env.get("SECENG_RELAY_CONTROL_SOCKET", "")
    key = env.get("OPENROUTER_API_KEY", "")
    key_name = env.get("OPENROUTER_KEY_NAME", "")
    for setting, valid in (
        ("SECENG_RELAY_SPOOL_ROOT", bool(spool) and Path(spool).is_absolute()),
        ("SECENG_RELAY_CONTROL_SOCKET", bool(control) and Path(control).is_absolute()),
        ("OPENROUTER_API_KEY", bool(key)),
        # Any name VMP stores, such as one per worker's key.
        ("OPENROUTER_KEY_NAME", KEY_NAME.fullmatch(key_name) is not None),
    ):
        if not valid:
            raise ServiceConfigError("invalid relay configuration", setting=setting)
    uid = _integer(env, "SECENG_RELAY_ALLOWED_UID", minimum=0, maximum=2**31 - 1)
    # ControlServer uses a 0700 directory and 0600 socket: only this user, or
    # root through its DAC override, can traverse and connect. Any other UID
    # could not reach it, even if SO_PEERCRED allowed it.
    if uid not in (os.geteuid(), 0):
        raise ServiceConfigError(
            "control peer cannot access private socket", setting="SECENG_RELAY_ALLOWED_UID"
        )
    root, socket_path = Path(spool), Path(control)
    _private_directory(root, "SECENG_RELAY_SPOOL_ROOT")
    _private_directory(socket_path.parent, "SECENG_RELAY_CONTROL_SOCKET")

    def limit(name: str) -> int:
        return _integer(env, f"SECENG_RELAY_{name}", minimum=1, maximum=2**31 - 1)

    limits = CaptureLimits(
        max_active=limit("MAX_ACTIVE"),
        queue_size=limit("QUEUE_SIZE"),
        max_chunk_bytes=limit("MAX_CHUNK_BYTES"),
        max_request_bytes=limit("MAX_REQUEST_BYTES"),
        max_response_bytes=limit("MAX_RESPONSE_BYTES"),
        max_event_bytes=limit("MAX_EVENT_BYTES"),
        max_record_bytes=limit("MAX_RECORD_BYTES"),
        max_spool_bytes=_optional_integer(
            env,
            "SECENG_RELAY_MAX_SPOOL_BYTES",
            CaptureLimits.max_spool_bytes,
            minimum=1,
            maximum=2**40,
        ),
    )
    max_registrations, max_connections = limit("MAX_REGISTRATIONS"), limit("MAX_CONNECTIONS")
    # Every registration holds its control connection as its lease.
    if max_connections <= max_registrations:
        raise ServiceConfigError(
            "invalid relay configuration", setting="SECENG_RELAY_MAX_CONNECTIONS"
        )
    # The unit's MemoryMax: the host's request budget derives from it, never set beside it.
    memory_max = _optional_integer(
        env,
        "SECENG_RELAY_MEMORY_MAX_BYTES",
        DEFAULT_MEMORY_MAX_BYTES,
        minimum=1024 * 1024 * 1024,
        maximum=2**40,
    )
    try:
        max_host_request_bytes = host_request_bytes(memory_max)
    except ValueError:
        raise ServiceConfigError(
            "invalid relay configuration", setting="SECENG_RELAY_MEMORY_MAX_BYTES"
        ) from None
    health_flag = env.get("SECENG_RELAY_HEALTH_FILE_ENABLED", "0")
    if health_flag not in {"0", "1"}:
        raise ServiceConfigError(
            "invalid relay configuration", setting="SECENG_RELAY_HEALTH_FILE_ENABLED"
        )
    return ServiceConfig(
        spool_root=root,
        control_path=socket_path,
        allowed_uid=uid,
        max_registrations=max_registrations,
        max_connections=max_connections,
        drain_timeout=float(_integer(env, "SECENG_RELAY_DRAIN_SECONDS", minimum=0, maximum=300)),
        sweep_interval=float(_integer(env, "SECENG_RELAY_SWEEP_SECONDS", minimum=1, maximum=86400)),
        limits=limits,
        api_key=key,
        key_name=key_name,
        trace_endpoint=env.get("SECENG_RELAY_OTLP_ENDPOINT") or None,
        health_file=health_flag == "1",
        max_host_connections=_optional_integer(
            env,
            "SECENG_RELAY_MAX_HOST_CONNECTIONS",
            ServiceConfig.max_host_connections,
            minimum=1,
            maximum=65536,
        ),
        memory_max_bytes=memory_max,
        max_host_request_bytes=max_host_request_bytes,
    )


def _report_health(control_path: Path, spool_ok: bool) -> None:
    """Read the local control protocol without registering a sandbox or invoking a model."""
    try:
        RelayClient(control_path, timeout=2).check_ready()
        control_ok = True
    except RelayClientError:
        control_ok = False
    ready = spool_ok and control_ok
    write_health_file(
        control_path.with_name("relay-health.json"),
        preflight_ok=ready,
        dependencies={"control_socket": control_ok, "spool": spool_ok},
        last_error_class=None if ready else "RelayPreflightFailed",
    )


def run_service(config: ServiceConfig, stop: threading.Event) -> None:
    """Serve until stopped and sweep unlocked spools older than seven days."""
    if not math.isfinite(config.sweep_interval) or config.sweep_interval <= 0:
        raise ServiceConfigError("invalid relay configuration")
    tracing: Tracing | None = None
    span_builder: Callable[[str, str], SpanFactory] | None = None
    if config.trace_endpoint is not None:
        try:
            from seceng_common.tracing import local_tracing

            tracing, _ = local_tracing(
                config.trace_endpoint,
                service_name="seceng-relay",
                scrubber=Scrubber([config.api_key]),
                allowed_names=frozenset({"relay.model_request"}),
            )

            def span_builder(step_uid: str, parent: str) -> SpanFactory:
                assert tracing is not None
                return lambda: tracing.span(
                    "relay.model_request", {"vmp.step_uid": step_uid}, parent_traceparent=parent
                )

        except Exception:
            logger.warning("relay tracing unavailable")
    registry = RelayRegistry(
        config.spool_root,
        api_key=config.api_key,
        key_name=config.key_name,
        max_registrations=config.max_registrations,
        limits=config.limits,
        drain_timeout=config.drain_timeout,
        span_builder=span_builder,
        budget=HostBudget(
            max_connections=config.max_host_connections,
            max_body_bytes=config.max_host_request_bytes,
        ),
    )
    control = ControlServer(
        config.control_path,
        registry,
        allowed_uid=config.allowed_uid,
        max_connections=config.max_connections,
    )
    reporter = None
    ready = threading.Event()
    try:
        control.start()
        if endpoint := os.getenv("VMP_HEARTBEAT_ENDPOINT"):
            try:
                reporter = HeartbeatReporter(
                    endpoint,
                    os.environ["VMP_WORKER_HEARTBEAT_TOKEN"],
                    lambda: {
                        "worker": "seceng-relay",
                        "unit": os.getenv("VMP_WORKER_UNIT") or socket.gethostname(),
                        "version": version("seceng-telemetry"),
                        "git_sha": os.getenv("VMP_WORKER_GIT_SHA"),
                        "preflight_ok": ready.is_set(),
                        "dependencies": {"relay": ready.is_set()},
                    },
                )
                reporter.start()
            except Exception:
                logger.warning("relay heartbeat unavailable")
        logger.info("relay service started")
        next_sweep = 0.0
        while not stop.is_set():
            now = time.monotonic()
            due = now >= next_sweep
            result = sweep_unclaimed(config.spool_root, remove_expired=due)
            if due:
                next_sweep = now + config.sweep_interval
            registry.metrics.set_unclaimed(result.unclaimed if not result.errors else None)
            if result.removed:
                # Recorded calls no worker claimed within retention are gone.
                logger.warning("relay spools swept", extra={"count": result.removed})
            if result.removed_directories:
                logger.info(
                    "relay step directories swept", extra={"count": result.removed_directories}
                )
            if config.health_file:
                _report_health(config.control_path, not result.errors)
            if result.errors:
                logger.warning("relay spool sweep failed")
                ready.clear()
            else:
                ready.set()
            if stop.wait(max(0.0, min(30.0, next_sweep - time.monotonic()))):
                break
    finally:
        control.close()
        if reporter is not None:
            reporter.stop(1)
        if tracing is not None:
            tracing.shutdown()
        logger.info("relay service stopped")


def main() -> int:
    """Run under systemd; errors produce fixed, content-free operational logs."""
    scrubber = Scrubber([os.environ.get("OPENROUTER_API_KEY", "")])
    handler = install_operational_logging(
        scrubber,
        messages={
            "relay service started",
            "relay service stopped",
            "relay spool sweep failed",
            "relay service failed",
            "relay tracing unavailable",
            "relay heartbeat unavailable",
            *INVALID_SETTING_MESSAGES.values(),
        },
        logger_names={__name__, "seceng_common.relay.http"},
        component="seceng-relay",
        lines_per_second=10,
    )
    stop = threading.Event()
    old = {}
    try:
        config = parse_config(os.environ)
        for signum in (signal.SIGINT, signal.SIGTERM):
            old[signum] = signal.signal(signum, lambda _signum, _frame: stop.set())
        run_service(config, stop)
        return 0
    except ServiceConfigError as err:
        # One of the registered literals above, chosen by the setting's name.
        if (refused := INVALID_SETTING_MESSAGES.get(err.setting or "")) is not None:
            logger.error(refused)
        logger.error("relay service failed")
        return 1
    except Exception:
        logger.error("relay service failed")
        return 1
    finally:
        for signum, previous in old.items():
            signal.signal(signum, previous)
        handler.close()


if __name__ == "__main__":
    raise SystemExit(main())
