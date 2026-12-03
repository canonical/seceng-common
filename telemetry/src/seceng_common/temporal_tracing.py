"""A worker-side interceptor for independently rooted, linked step traces."""

from __future__ import annotations

import dataclasses
import json
import uuid
from typing import Any

from temporalio import activity
from temporalio.worker import ActivityInboundInterceptor, ExecuteActivityInput, Interceptor

from seceng_common.step_debug import step_debug_scope
from seceng_common.tracing import Tracing


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate envelope key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("invalid envelope constant")


class StepTracingInterceptor(Interceptor):
    """Trace only explicitly named, thin-envelope activity types.

    The traceparent is added to a worker-local copy of the activity argument;
    neither Temporal history nor the original input is changed. Invalid or
    oversized envelopes pass through unchanged. The activity always runs even
    if tracing fails.
    """

    def __init__(self, tracing: Tracing, *, activity_types: frozenset[str]) -> None:
        self._tracing = tracing
        self._activity_types = activity_types

    def intercept_activity(self, next: ActivityInboundInterceptor) -> ActivityInboundInterceptor:
        return _StepTracingInbound(next, self._tracing, self._activity_types)


class _StepTracingInbound(ActivityInboundInterceptor):
    def __init__(
        self, next: ActivityInboundInterceptor, tracing: Tracing, activity_types: frozenset[str]
    ) -> None:
        super().__init__(next)
        self._tracing = tracing
        self._activity_types = activity_types

    async def execute_activity(self, input: ExecuteActivityInput) -> Any:
        envelope: dict[str, Any] | None = None
        step_uid = ""
        anchor: str | None = None
        try:
            if activity.info().activity_type in self._activity_types and input.args:
                raw = input.args[0]
                if isinstance(raw, str) and len(raw) <= 65536 and len(raw.encode("utf-8")) <= 65536:
                    candidate = json.loads(
                        raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant
                    )
                    if isinstance(candidate, dict) and isinstance(candidate.get("step_uid"), str):
                        step_uid = str(uuid.UUID(candidate["step_uid"]))
                        candidate_anchor = candidate.get("anchor_traceparent")
                        if candidate_anchor is None or isinstance(candidate_anchor, str):
                            anchor = candidate_anchor
                            envelope = candidate
        except Exception:
            envelope = None
        if envelope is None:
            return await self.next.execute_activity(input)

        with (
            step_debug_scope(),
            self._tracing.span(
                "activity.step",
                {"vmp.step_uid": step_uid},
                new_trace=True,
                anchor_traceparent=anchor,
            ) as span,
        ):
            if span is None:
                return await self.next.execute_activity(input)
            try:
                envelope["traceparent"] = span.traceparent
                args = [json.dumps(envelope, separators=(",", ":")), *input.args[1:]]
                local_input = dataclasses.replace(input, args=args)
            except Exception:
                local_input = input
            return await self.next.execute_activity(local_input)
