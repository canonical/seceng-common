# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
"""Forward a release's operational endpoints and COS assets from a machine charm."""

from __future__ import annotations

import importlib
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

import ops

from .health import status_from_health_file
from .supervision import SupervisorMetrics
from .systemd import SystemDService


def observe_release(
    charm: ops.CharmBase,
    *,
    root: Path,
    service: SystemDService,
    worker: str | None,
    endpoints: list[dict[str, Any]],
    relay_socket: Path | None = None,
    dashboards: Path | None = None,
    rules: Path | None = None,
    health_file: Path | None = None,
) -> ops.Object:
    """Register COS with the charm's vendored relation library and active release.

    A release without a metrics listener must not advertise the provider's
    default localhost:80 target or its generic target-down alert.
    """
    provider = importlib.import_module('charms.grafana_agent.v0.cos_agent').COSAgentProvider
    supervision = SupervisorMetrics(
        charm,
        root=root,
        service=service,
        worker=worker,
        enabled=bool(endpoints or health_file),
        relay_socket=relay_socket,
    )

    class ReleaseProvider(provider):  # type: ignore[misc, valid-type]  # The charm supplies its pinned Juju library.
        def collect_health_status(self, event: ops.CollectStatusEvent) -> None:
            if health_file is not None:
                status = status_from_health_file(health_file, max_age=timedelta(minutes=3))
                if not isinstance(status, ops.ActiveStatus):
                    event.add_status(status)

        @property
        def _metrics_alert_rules(self) -> dict[str, Any]:
            if not endpoints and not supervision.scrape_jobs():
                return {'groups': []}
            base: dict[str, Any] = super()._metrics_alert_rules
            if rules:
                topology = importlib.import_module('cosl').JujuTopology.from_charm(charm)
                return supervision.add_rules(base, topology)
            return base

    source = ReleaseProvider(
        charm,
        relation_name='cos-agent',
        metrics_endpoints=endpoints,
        scrape_configs=supervision.scrape_jobs,
        metrics_rules_dir=os.path.relpath(rules, charm.charm_dir) if rules else supervision.rules_dir,
        dashboard_dirs=[os.path.relpath(dashboards, charm.charm_dir)] if dashboards else [],
        refresh_events=[charm.on.config_changed, charm.on.upgrade_charm, charm.on.update_status],
    )
    if health_file is not None and worker is not None:
        charm.framework.observe(charm.on.collect_unit_status, source.collect_health_status)
    return source
