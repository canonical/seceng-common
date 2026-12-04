"""Content-limited Sentry event processing for SE175 services."""

from __future__ import annotations

import contextlib
import re
from datetime import datetime
from typing import Any, cast

from seceng_common.schema import operational_attributes
from seceng_common.scrubber import Scrubber

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,199}\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,199}\Z")
_EVENT_ID = re.compile(r"[0-9a-fA-F]{32}\Z")


class SentryRedactor:
    """Rebuild exception events from explicitly approved content-free fields.

    Frame names are included only when explicitly registered by the service;
    exception messages, frame locals/source, breadcrumbs, requests and arbitrary
    contexts are never copied. The caller must register all live secret values
    with the scrubber before they can occur in an event.
    """

    def __init__(self, scrubber: Scrubber, *, allowed_frames: set[tuple[str, str]]) -> None:
        self._scrubber = scrubber
        self._frames = frozenset(allowed_frames)

    def before_send(self, event: dict[str, Any], hint: dict[str, Any]) -> dict[str, Any] | None:
        """Return a minimal event, or drop it on malformed data or scrub failure."""
        try:
            return self._event(event)
        except Exception:
            return None

    def _event(self, event: dict[str, Any]) -> dict[str, Any] | None:
        exception = event.get("exception")
        if not isinstance(exception, dict) or not isinstance(exception.get("values"), list):
            return None
        values = []
        for item in exception["values"]:
            if not isinstance(item, dict):
                continue
            name = item.get("type")
            if not isinstance(name, str) or not _NAME.fullmatch(name):
                name = "Exception"
            clean: dict[str, Any] = {"type": self._scrubber.text(name)}
            stack = item.get("stacktrace")
            if isinstance(stack, dict) and isinstance(stack.get("frames"), list):
                frames = []
                for frame in stack["frames"]:
                    if not isinstance(frame, dict):
                        continue
                    module, function = frame.get("module"), frame.get("function")
                    if not isinstance(module, str) or not isinstance(function, str):
                        continue
                    if (module, function) not in self._frames:
                        continue
                    if not _NAME.fullmatch(module) or not _NAME.fullmatch(function):
                        continue
                    safe_frame: dict[str, Any] = {
                        "module": self._scrubber.text(module),
                        "function": self._scrubber.text(function),
                    }
                    lineno = frame.get("lineno")
                    if type(lineno) is int and 0 <= lineno < 2**31:
                        safe_frame["lineno"] = lineno
                    if type(frame.get("in_app")) is bool:
                        safe_frame["in_app"] = frame["in_app"]
                    frames.append(safe_frame)
                if frames:
                    clean["stacktrace"] = {"frames": frames}
            values.append(clean)
        if not values:
            return None
        result: dict[str, Any] = {"exception": {"values": values}, "platform": "python"}
        event_id = event.get("event_id")
        if isinstance(event_id, str) and _EVENT_ID.fullmatch(event_id):
            result["event_id"] = event_id.lower()
        level = event.get("level")
        if level in {"debug", "info", "warning", "error", "fatal"}:
            result["level"] = level
        environment = event.get("environment")
        if environment in {"staging", "prod"}:
            result["environment"] = environment
        release = event.get("release")
        if isinstance(release, str) and _VERSION.fullmatch(release):
            result["release"] = self._scrubber.text(release)
        timestamp = event.get("timestamp")
        if isinstance(timestamp, str):
            with contextlib.suppress(ValueError):
                result["timestamp"] = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                ).isoformat()
        tags = event.get("tags")
        if isinstance(tags, dict):
            result["tags"], _ = operational_attributes(tags, self._scrubber)
        return result

    def sdk_options(self) -> dict[str, Any]:
        """Options for services that initialize their own Sentry client."""
        return {
            "before_send": self.before_send,
            "before_send_transaction": lambda _event, _hint: None,
            "include_local_variables": False,
            "max_request_body_size": "never",
            "send_default_pii": False,
            "traces_sample_rate": 0.0,
            "profiles_sample_rate": 0.0,
        }

    def install_global_processor(self) -> None:
        """Install before temporal-lib-py creates its Sentry client."""
        from sentry_sdk.scope import add_global_event_processor
        from sentry_sdk.types import Event

        def processor(event: Event, hint: dict[str, Any]) -> Event | None:
            result = self.before_send(dict(event), hint)
            return cast(Event, result) if result is not None else None

        add_global_event_processor(processor)
