"""Construct a Temporal runtime whose Core logs use the operational channel."""

from __future__ import annotations

import logging

from temporalio.runtime import (
    LogForwardingConfig,
    LoggingConfig,
    PrometheusConfig,
    Runtime,
    TelemetryConfig,
    TelemetryFilter,
)

from seceng_common.export_metrics import exports
from seceng_common.operational_logging import log_field_drops

logger = logging.getLogger(__name__)


def attach_export_counters(runtime: Runtime) -> None:
    try:
        fields = runtime.metric_meter.create_counter("vmp_log_fields_dropped_total")
        log_field_drops.attach(
            runtime, lambda component, count: fields.add(count, {"component": component})
        )
    except Exception:
        logger.warning("Log field counter could not attach to Temporal metrics")
    try:
        sent, dropped = (
            runtime.metric_meter.create_counter(f"vmp_telemetry_export_{state}_total")
            for state in ("sent", "dropped")
        )
        exports.attach(
            lambda exporter, lost, n: (dropped if lost else sent).add(n, {"exporter": exporter}),
            owner=runtime,
        )
    except Exception:
        logger.warning("Export counters could not attach to Temporal metrics")


def create_temporal_runtime(prometheus_port: str | int | None = None) -> Runtime:
    """Create one runtime per process and reuse it for all client connections.

    Install content-limited operational logging first, including for the
    ``temporalio.core`` logger. Core forwards arbitrary message and field data;
    this configuration alone does not sanitize the Python log records.

    The metrics listener retains temporallib's existing all-interface binding.
    If it cannot start, retry without metrics so telemetry cannot prevent the
    worker from connecting. An error creating the logging-only runtime raises.
    """
    port = 0
    if prometheus_port is not None and prometheus_port != "":
        try:
            if isinstance(prometheus_port, bool):
                raise ValueError
            port = int(prometheus_port)
            if not 0 <= port <= 65535:
                raise ValueError
        except (ValueError, TypeError):
            logger.warning("Invalid Temporal metrics port")
            port = 0

    forwarding = LogForwardingConfig(
        logger=logging.getLogger("temporalio.core"),
        append_target_to_name=False,
        prepend_target_on_message=False,
        append_log_fields_to_message=False,
    )
    logging_config = LoggingConfig(
        filter=TelemetryFilter(core_level="WARN", other_level="ERROR"),
        forwarding=forwarding,
    )
    try:
        runtime = Runtime(
            telemetry=TelemetryConfig(
                attach_service_name=False,
                logging=logging_config,
                metrics=PrometheusConfig(bind_address=f"0.0.0.0:{port}") if port else None,
            )
        )
    except Exception:
        if not port:
            raise
        logger.warning("Temporal metrics could not start")
        return Runtime(telemetry=TelemetryConfig(logging=logging_config))
    if port:
        attach_export_counters(runtime)
    return runtime
