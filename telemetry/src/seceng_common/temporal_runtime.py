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
from seceng_common.operational_logging import log_field_drops, log_message_blanks

logger = logging.getLogger(__name__)

CORE_LOGGER = "temporalio.core"
#: Fixed messages for Core's forwarded records, whose text names workflows,
#: activities and their errors. The first matching marker wins.
CORE_MESSAGES = (
    ("nondetermin", "Temporal Core: nondeterminism detected"),
    ("failing workflow task", "Temporal Core: workflow task failed"),
    ("activity", "Temporal Core: activity task problem"),
    ("poll", "Temporal Core: task queue poll problem"),
)
CORE_DEFAULT_MESSAGE = "Temporal Core warning"


class CoreLogFilter(logging.Filter):
    """Replace Core's free text with a fixed message chosen by a coarse marker."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            text = record.getMessage().casefold()
        except Exception:
            text = ""
        record.msg = next(
            (fixed for marker, fixed in CORE_MESSAGES if marker in text), CORE_DEFAULT_MESSAGE
        )
        record.args = ()
        return True


def install_core_log_filter() -> None:
    """Make Core's forwarded warnings readable under the operational handler. Idempotent."""
    core = logging.getLogger(CORE_LOGGER)
    if not any(isinstance(f, CoreLogFilter) for f in core.filters):
        core.addFilter(CoreLogFilter())


def attach_export_counters(runtime: Runtime) -> None:
    try:
        fields = runtime.metric_meter.create_counter("vmp_log_fields_dropped_total")
        log_field_drops.attach(
            runtime, lambda component, count: fields.add(count, {"component": component})
        )
    except Exception:
        logger.warning("Log field counter could not attach to Temporal metrics")
    try:
        blanked = runtime.metric_meter.create_counter("vmp_log_messages_blanked_total")
        log_message_blanks.attach(
            runtime, lambda component, count: blanked.add(count, {"component": component})
        )
    except Exception:
        logger.warning("Blanked message counter could not attach to Temporal metrics")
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

    install_core_log_filter()
    forwarding = LogForwardingConfig(
        logger=logging.getLogger(CORE_LOGGER),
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
