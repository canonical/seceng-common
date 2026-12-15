"""Relay request spans join the registered step without exporting content."""

import os
import tempfile
import uuid
from pathlib import Path

import httpx
import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from seceng_common.relay.client import RelayClient
from seceng_common.relay.control import ControlServer
from seceng_common.relay.http import _safe_span
from seceng_common.relay.registry import CaptureLimits, RelayRegistry
from seceng_common.scrubber import Scrubber
from seceng_common.tracing import Tracing


def test_control_traceparent_produces_remote_child_for_real_relay_call(tmp_path):
    exporter = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing = Tracing(
        provider,
        Scrubber(["fixture-secret"]),
        allowed_names=frozenset({"step", "relay.model_request"}),
    )
    step_uid = str(uuid.uuid4())
    with tracing.span("step", {"vmp.step_uid": step_uid}, new_trace=True) as step:
        assert step is not None
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    limits = CaptureLimits(4, 8, 8192, 8192, 8192, 8192, 8192)
    registry = RelayRegistry(
        root,
        api_key="fixture-secret",
        max_registrations=4,
        limits=limits,
        drain_timeout=3,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=iter([b"{}"]))),
        span_builder=lambda uid, parent: (
            lambda: tracing.span(
                "relay.model_request",
                {"vmp.step_uid": uid, "prompt": "private-prompt"},
                parent_traceparent=parent,
            )
        ),
    )
    with tempfile.TemporaryDirectory(prefix="seceng-trace-") as directory:
        path = Path(directory) / "control.sock"
        control = ControlServer(path, registry, allowed_uid=os.geteuid(), max_connections=4)
        control.start()
        try:
            client = RelayClient(path, timeout=5)
            registration = client.register(
                step_uid=step_uid,
                sandbox="candidate",
                role="reviewer",
                conversation="candidate",
                key_name="dev",
                attempt=1,
                traceparent=step.traceparent,
            )
            with httpx.Client(transport=httpx.HTTPTransport(uds=str(registration.socket))) as model:
                assert (
                    model.post(
                        "http://localhost/api/v1/chat/completions?opaque=fixture-secret",
                        json={
                            "model": "m",
                            "messages": [{"role": "user", "content": "fixture-secret"}],
                        },
                    ).status_code
                    == 200
                )
            assert client.deregister(registration).spool_usable
        finally:
            control.close()
    spans = {span.name: span for span in exporter.get_finished_spans()}
    assert set(spans) == {"step", "relay.model_request", "http.request"}
    child = spans["relay.model_request"]
    assert child.context.trace_id == int(step.trace_id, 16)
    assert child.parent.span_id == int(step.span_id, 16)
    assert child.attributes["vmp.step_uid"] == step_uid
    outgoing = spans["http.request"]
    assert outgoing.parent.span_id == child.context.span_id
    assert outgoing.attributes == {
        "vmp.schema_version": "1",
        "http.request.method": "POST",
        "url.path": "/api/v1/chat/completions",
        "http.response.status_code": 200,
    }
    assert "private-prompt" not in child.to_json() and "fixture-secret" not in child.to_json()
    assert tracing.shutdown()


def test_broken_instrumentation_never_changes_forwarding_behavior():
    class Broken:
        def __enter__(self):
            raise RuntimeError("private trace failure")

        def __exit__(self, *args):
            raise RuntimeError("private trace failure")

    with _safe_span(lambda: Broken()):
        result = 42
    assert result == 42
    with pytest.raises(ValueError, match="caller error"), _safe_span(lambda: Broken()):
        raise ValueError("caller error")

    class BrokenExit:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            raise RuntimeError("private trace failure")

    with _safe_span(lambda: BrokenExit()):
        result = 43
    assert result == 43
    with pytest.raises(ValueError, match="caller error"), _safe_span(lambda: BrokenExit()):
        raise ValueError("caller error")


def test_invalid_traceparent_and_broken_span_builder_do_not_block_registration(tmp_path):
    root = tmp_path / "steps"
    root.mkdir(mode=0o700)
    seen = []

    def broken_builder(uid, parent):
        seen.append((uid, parent))
        raise RuntimeError("private instrumentation failure")

    registry = RelayRegistry(
        root,
        api_key="fixture-secret",
        max_registrations=2,
        limits=CaptureLimits(4, 8, 8192, 8192, 8192, 8192, 8192),
        drain_timeout=3,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=iter([b"{}"]))),
        span_builder=broken_builder,
    )
    step_uid = str(uuid.uuid4())
    for sandbox, parent in (
        ("invalid", "private-prompt"),
        ("broken", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"),
    ):
        path = registry.register(
            step_uid=step_uid,
            sandbox=sandbox,
            role="reviewer",
            conversation=sandbox,
            key_name="dev",
            attempt=1,
            traceparent=parent,
        )
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as model:
            assert (
                model.post(
                    "http://localhost/api/v1/chat/completions",
                    json={
                        "model": "m",
                        "messages": [],
                    },
                ).status_code
                == 200
            )
        assert registry.deregister(step_uid=step_uid, sandbox=sandbox).spool_usable
    assert len(seen) == 1 and seen[0][1].startswith("00-")
