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

#: The ``charms.grafana_agent.v0.cos_agent`` this module is written and tested against:
#: ``extra_alert_groups`` and the ``_metrics_alert_rules`` property both exist from it.
COS_AGENT_LIBAPI = 0
COS_AGENT_MIN_LIBPATCH = 27
# A writer that does not state its interval is stale after three of the default 60 s.
_HEALTH_MAX_AGE = timedelta(minutes=3)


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
    progress_max_age: timedelta | None = None,
) -> ops.Object:
    """Register COS with the charm's vendored relation library and active release.

    A release without a metrics listener must not advertise the provider's
    default localhost:80 target or its generic target-down alert. The health
    file sets the unit's status; with ``progress_max_age``, a queue worker is
    active only while every queue it serves has polled that recently. With a
    ``relay_socket``, a relay restart held while the relay has registrations is
    applied at the next update once it has none, and the unit status says so.
    Only then is the relay module imported: a charm without the recording
    service may leave it out of its pack.

    The charm must vendor ``cos_agent`` LIBAPI 0 at LIBPATCH 27 or later.
    """
    library = importlib.import_module('charms.grafana_agent.v0.cos_agent')
    if getattr(library, 'LIBAPI', None) != COS_AGENT_LIBAPI or getattr(library, 'LIBPATCH', 0) < (
        COS_AGENT_MIN_LIBPATCH
    ):
        raise RuntimeError(
            f'charms.grafana_agent.v0.cos_agent LIBAPI {COS_AGENT_LIBAPI}, LIBPATCH {COS_AGENT_MIN_LIBPATCH} '
            'or later is required'
        )
    provider = library.COSAgentProvider
    supervision = SupervisorMetrics(
        charm,
        root=root,
        service=service,
        worker=worker,
        enabled=bool(endpoints or health_file),
        relay_socket=relay_socket,
    )

    def supervision_rules() -> dict[str, Any]:
        """Return the supervision rules to add beside a release's own rules directory."""
        if not rules:
            # The provider reads the supervision rules directory itself.
            return {'groups': []}
        topology = importlib.import_module('cosl').JujuTopology.from_charm(charm)
        return supervision.add_rules({'groups': []}, topology)

    class ReleaseProvider(provider):  # type: ignore[misc, valid-type]  # The charm supplies its pinned Juju library.
        def collect_health_status(self, event: ops.CollectStatusEvent) -> None:
            if health_file is not None:
                status = status_from_health_file(
                    health_file, max_age=_HEALTH_MAX_AGE, progress_max_age=progress_max_age
                )
                if not isinstance(status, ops.ActiveStatus):
                    event.add_status(status)

        # The one private member used: the provider has no public way to leave out
        # its generic up-based rules for a release that advertises no target.
        @property
        def _metrics_alert_rules(self) -> dict[str, Any]:
            if not endpoints and not supervision.scrape_jobs():
                return {'groups': []}
            base: dict[str, Any] = super()._metrics_alert_rules
            return base

    source = ReleaseProvider(
        charm,
        relation_name='cos-agent',
        metrics_endpoints=endpoints,
        scrape_configs=supervision.scrape_jobs,
        metrics_rules_dir=os.path.relpath(rules, charm.charm_dir) if rules else supervision.rules_dir,
        dashboard_dirs=[os.path.relpath(dashboards, charm.charm_dir)] if dashboards else [],
        refresh_events=[charm.on.config_changed, charm.on.upgrade_charm, charm.on.update_status],
        extra_alert_groups=supervision_rules,
    )
    if health_file is not None and worker is not None:
        charm.framework.observe(charm.on.collect_unit_status, source.collect_health_status)
    if relay_socket is not None:
        # The recording service's held restart: applied once the relay is idle, shown until then.
        from .relay import HeldRelayRestart

        source.held_relay_restart = HeldRelayRestart(charm, root)
    return source
