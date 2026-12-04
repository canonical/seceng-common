"""Names and privacy filtering for operational SE175 attributes."""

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

    A missing or unknown product is treated as private. This cannot establish
    that a caller put the right kind of value under an allowed field; producers
    still need the plan's field and fixed-message checks.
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
        elif (
            value is None
            or type(value) is bool
            or (type(value) is int and -(2**63) <= value < 2**63)
            or (type(value) is float and math.isfinite(value))
        ):
            result[key] = value
        else:
            dropped += 1
    return result, dropped
