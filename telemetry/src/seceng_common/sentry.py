"""Content-limited Sentry event processing for VMP services."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Iterable
from datetime import datetime
from typing import TYPE_CHECKING, Any, cast

from seceng_common.schema import operational_attributes
from seceng_common.scrubber import Scrubber

if TYPE_CHECKING:
    from sentry_sdk.types import Event

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,199}\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,199}\Z")
_EVENT_ID = re.compile(r"[0-9a-fA-F]{32}\Z")
#: Sentry refuses a tag value longer than this.
_TAG_LIMIT = 200


class SentryRedactor:
    """Rebuild exception events from explicitly approved content-free fields.

    A frame keeps its module, function and line when it is registered in
    ``allowed_frames``, or when Sentry marks it ``in_app`` and its module is in one
    of ``in_app_packages`` (the service's own package). Exception messages, frame
    locals and source, file names, breadcrumbs, requests and arbitrary contexts
    are never copied. The caller must register all live secret values with the
    scrubber before they can occur in an event.
    """

    def __init__(
        self,
        scrubber: Scrubber,
        *,
        allowed_frames: set[tuple[str, str]],
        in_app_packages: Iterable[str] = (),
    ) -> None:
        self._scrubber = scrubber
        self._frames = frozenset(allowed_frames)
        self._packages = tuple(p for p in in_app_packages if _NAME.fullmatch(p))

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
                    if (module, function) not in self._frames and not self._own(frame, module):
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
        # A global processor runs before the client serialises the timestamp.
        if isinstance(timestamp, datetime) and timestamp.utcoffset() is not None:
            result["timestamp"] = timestamp.isoformat()
        elif isinstance(timestamp, str):
            with contextlib.suppress(ValueError):
                result["timestamp"] = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                ).isoformat()
        tags = event.get("tags")
        if isinstance(tags, dict):
            result["tags"], _ = operational_attributes(tags, self._scrubber, limit=_TAG_LIMIT)
        return result

    def _own(self, frame: dict[str, Any], module: str) -> bool:
        return frame.get("in_app") is True and any(
            module == package or module.startswith(f"{package}.") for package in self._packages
        )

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
        """Install before temporal-lib-py creates its Sentry client.

        A global processor runs before the client adds ``release``,
        ``environment``, ``server_name`` and ``sdk`` from its own options, so those
        come from configuration, not from the event. Prefer :meth:`sdk_options`'
        ``before_send`` where the service creates the client itself.
        """
        from sentry_sdk.scope import add_global_event_processor

        def processor(event: Event, hint: dict[str, Any]) -> Event | None:
            result = self.before_send(dict(event), hint)
            return cast("Event", result) if result is not None else None

        add_global_event_processor(processor)
