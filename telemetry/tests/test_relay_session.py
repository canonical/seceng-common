"""A registered relay is closed after the sandbox and never masks its outcome."""

import json
import os
import tempfile
import uuid
from pathlib import Path

import httpx
import pytest

from seceng_common.relay.capture import CaptureResult
from seceng_common.relay.client import RelayClient, RelayClientError, RelayRegistration
from seceng_common.relay.control import ControlServer
from seceng_common.relay.registry import CaptureLimits, RelayRegistry
from seceng_common.relay.session import registered_relay


class Client:
    def __init__(self, fail_close=False):
        self.calls = []
        self.fail_close = fail_close

    def register(self, **kwargs):
        self.calls.append(("register", kwargs))
        return RelayRegistration(Path("/tmp/example.sock"), "private-capability")

    def deregister(self, registration):
        self.calls.append(("deregister", registration.socket))
        if self.fail_close:
            raise RuntimeError("private failure")
        return CaptureResult(1, 0, 0, True, True)


def test_session_passes_explicit_attribution_and_closes_after_the_body():
    client = Client()
    closed = []
    with registered_relay(
        client,
        step_uid="step",
        sandbox="box",
        role="reviewer",
        conversation="review",
        key_name="dev",
        attempt=2,
        traceparent="trace",
        on_close=closed.append,
    ) as path:
        assert path == Path("/tmp/example.sock") and len(client.calls) == 1
    assert client.calls[0][1]["attempt"] == 2 and client.calls[0][1]["traceparent"] == "trace"
    assert client.calls[1][0] == "deregister" and closed[0].spool_usable


def test_close_failure_or_callback_failure_never_masks_the_operation():
    client = Client(fail_close=True)
    closed = []
    with (
        pytest.raises(ValueError, match="operation"),
        registered_relay(
            client,
            step_uid="step",
            sandbox="box",
            role="reviewer",
            conversation="review",
            key_name="dev",
            attempt=1,
            traceparent=None,
            on_close=closed.append,
        ),
    ):
        raise ValueError("operation")
    assert closed == [None]

    def broken(_result):
        raise RuntimeError("private callback")

    with registered_relay(
        client,
        step_uid="step",
        sandbox="box",
        role="reviewer",
        conversation="review",
        key_name="dev",
        attempt=1,
        traceparent=None,
        on_close=broken,
    ):
        pass


def test_real_session_serves_a_call_and_reports_its_durable_spool(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    registry = RelayRegistry(
        root,
        api_key="fixture-key",
        max_registrations=2,
        limits=CaptureLimits(4, 8, 8192, 8192, 8192, 8192, 8192),
        drain_timeout=3,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=iter([b"{}"]))),
    )
    with tempfile.TemporaryDirectory(prefix="seceng-session-") as directory:
        path = Path(directory) / "control.sock"
        control = ControlServer(path, registry, allowed_uid=os.geteuid(), max_connections=4)
        control.start()
        try:
            closed = []
            uid = str(uuid.uuid4())
            with (
                registered_relay(
                    RelayClient(path, timeout=5),
                    step_uid=uid,
                    sandbox="review",
                    role="reviewer",
                    conversation="review",
                    key_name="dev",
                    attempt=1,
                    traceparent=None,
                    parent_span_id="1234567890abcdef",
                    on_close=closed.append,
                ) as listener,
                httpx.Client(transport=httpx.HTTPTransport(uds=str(listener))) as client,
            ):
                assert (
                    client.post(
                        "http://localhost/api/v1/chat/completions",
                        json={"model": "m", "messages": []},
                    ).status_code
                    == 200
                )
            assert len(closed) == 1 and closed[0].drained and closed[0].spool_usable
            record = json.loads((root / uid / "review.jsonl").read_text())
            assert record["payload"]["parent_span_id"] == "1234567890abcdef"
            with pytest.raises(RelayClientError):
                RelayClient(path, timeout=5).register(
                    step_uid=uid,
                    sandbox="invalid",
                    role="reviewer",
                    conversation="review",
                    key_name="dev",
                    attempt=1,
                    parent_span_id="0000000000000000",
                )
        finally:
            control.close()
