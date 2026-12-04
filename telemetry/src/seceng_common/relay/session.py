"""Scoped control-client registration for one sandbox model listener."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from seceng_common.relay.capture import CaptureResult
from seceng_common.relay.client import RelayClient


@contextmanager
def registered_relay(
    client: RelayClient,
    *,
    step_uid: str,
    sandbox: str,
    role: str,
    conversation: str,
    key_name: str,
    attempt: int,
    traceparent: str | None,
    on_close: Callable[[CaptureResult | None], None],
    parent_span_id: str | None = None,
) -> Iterator[Path]:
    """Yield one listener and report whether its spool drained after teardown.

    Identity and attribution are supplied by the caller. A missing relay is a
    route failure; once a model call has run, a control or callback failure
    while closing must not alter the operation's result. A ``None`` result
    means the caller must not merge that spool.
    """
    registration = client.register(
        step_uid=step_uid,
        sandbox=sandbox,
        role=role,
        conversation=conversation,
        key_name=key_name,
        attempt=attempt,
        traceparent=traceparent,
        parent_span_id=parent_span_id,
    )
    try:
        yield registration.socket
    finally:
        result = None
        with suppress(Exception):
            result = client.deregister(registration)
        with suppress(Exception):
            on_close(result)
