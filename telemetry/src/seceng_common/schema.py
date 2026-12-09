"""Names and privacy filtering for operational attributes."""

from __future__ import annotations

import math
import re
import uuid
from typing import Any

from seceng_common.scrubber import Scrubber

SCHEMA_VERSION = "1"
IDENTIFIERS = frozenset(
    {
        "vmp.schema_version",
        "vmp.env",
        "vmp.pipeline",
        "vmp.case_id",
        "vmp.job_id",
        "vmp.run_id",
        "vmp.run_number",
        "vmp.step_uid",
        "vmp.stage",
        "vmp.occurrence",
        "vmp.attempt",
        "vmp.wave_id",
        "vmp.layer_index",
        "vmp.intake_cycle",
        "vmp.intake_batch",
        "vmp.vulnerability_key",
        "vmp.package",
        "vmp.release_target",
        "vmp.product",
        "temporal.workflow_id",
        "temporal.run_id",
        "temporal.activity_id",
        "temporal.task_queue",
        "worker.name",
        "worker.version",
        "worker.git_sha",
        "llm.model_id",
        "llm.role",
        "llm.generation_id",
        "llm.transcript",
        "llm.seq",
        "otel.trace_id",
        "span_id",
        "mlflow.trace_id",
    }
)
_PRIVATE_IDENTIFIERS = frozenset(
    {
        "vmp.package",
        "vmp.vulnerability_key",
        "vmp.release_target",
        "vmp.case_id",
        # Current pipeline workflow IDs embed package, release and CVE.
        "temporal.workflow_id",
        "temporal.activity_id",
        "llm.transcript",
    }
)
_PUBLIC_PRODUCTS = frozenset({"ubuntu", "uct", "esm", "soss"})
#: Value grammars: an allowed key is not enough, its value must have the key's shape.
_INT_FIELDS = frozenset(
    {
        "count",
        "size_bytes",
        "vmp.run_number",
        "vmp.attempt",
        "vmp.occurrence",
        "vmp.layer_index",
        "llm.seq",
    }
)
_NUMBER_FIELDS = frozenset({"duration_seconds"})
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_ERROR_CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,99}\Z")
#: Every other identifier: a bounded token, never free text.
_IDENTIFIER = re.compile(r"[A-Za-z0-9._:/+@-]{1,200}\Z")
_OPERATIONAL_FIELDS = frozenset(
    {"error.class", "duration_seconds", "count", "size_bytes", "sha256"}
)
_UUID_FIELDS = frozenset(
    {"vmp.job_id", "vmp.run_id", "vmp.step_uid", "vmp.wave_id", "llm.transcript"}
)
_ENUM_FIELDS = {
    "vmp.product": _PUBLIC_PRODUCTS | {"cppa"},
    "vmp.pipeline": frozenset({"patching", "intake"}),
    "vmp.env": frozenset({"staging", "prod"}),
}


def operational_attributes(
    fields: dict[str, Any], scrubber: Scrubber, *, limit: int = 2048
) -> tuple[dict[str, Any], int]:
    """Filter to bounded scalar fields, masking identifiers for private products.

    A missing or unknown product is treated as private. Each allowed key has a
    value grammar (integers, a finite number, a sha256 digest, an exception class,
    a UUID, an enum or a bounded identifier token), so text under an allowed key
    is dropped and counted rather than exported.
    """
    if type(limit) is not int or limit <= 0:
        raise ValueError("invalid attribute limit")
    product = fields.get("vmp.product")
    public = isinstance(product, str) and product.casefold() in _PUBLIC_PRODUCTS
    result: dict[str, Any] = {"vmp.schema_version": SCHEMA_VERSION}
    dropped = 0
    for key, value in fields.items():
        if key == "vmp.schema_version":
            continue
        if key in {"otel.trace_id", "span_id"}:
            length = 32 if key == "otel.trace_id" else 16
            if (
                not isinstance(value, str)
                or len(value) != length
                or not re.fullmatch("[0-9a-f]+", value)
                or int(value, 16) == 0
            ):
                dropped += 1
                continue
        if key not in IDENTIFIERS and key not in _OPERATIONAL_FIELDS:
            dropped += 1
            continue
        if key in _PRIVATE_IDENTIFIERS and not public:
            dropped += 1
            continue
        if (
            key in (_UUID_FIELDS | _ENUM_FIELDS.keys())
            and value is not None
            and not isinstance(value, str)
        ):
            dropped += 1
            continue
        if value is not None and not _shaped(key, value):
            dropped += 1
            continue
        if isinstance(value, str):
            if key in _UUID_FIELDS:
                try:
                    value = str(uuid.UUID(value))
                except ValueError:
                    dropped += 1
                    continue
            if key in _ENUM_FIELDS:
                value = value.casefold()
                if value not in _ENUM_FIELDS[key]:
                    dropped += 1
                    continue
            # Byte caps are applied after redaction so a cut never reveals a
            # prefix of a registered secret.
            text = scrubber.text(value).encode("utf-8", "replace")[:limit].decode("utf-8", "ignore")
            result[key] = text
        else:
            result[key] = value
    return result, dropped


def _shaped(key: str, value: Any) -> bool:
    """Whether a non-null value has the shape its key allows."""
    if key in _INT_FIELDS:
        return type(value) is int and -(2**63) <= value < 2**63
    if key in _NUMBER_FIELDS:
        return (type(value) is int and -(2**63) <= value < 2**63) or (
            type(value) is float and math.isfinite(value)
        )
    if not isinstance(value, str):
        return False
    if key == "sha256":
        return bool(_DIGEST.fullmatch(value))
    if key == "error.class":
        return bool(_ERROR_CLASS.fullmatch(value))
    if key in _UUID_FIELDS or key in _ENUM_FIELDS or key in {"otel.trace_id", "span_id"}:
        return True  # Checked against their own formats above and below.
    return bool(_IDENTIFIER.fullmatch(value))
