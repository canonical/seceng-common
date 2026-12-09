"""Publish a transcript under VMP's artifact prefix with the agent's own credentials.

VMP has no brokered upload: an agent puts the object with its own object-store
credentials, then registers it. This needs the ``s3`` extra (boto3).
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from seceng_common.worker_io import trace_s3_client

#: Prefixes VMP gives a step (``jobs/...``) or an intake cycle (``intake/...``).
_PREFIXES = ("jobs/", "intake/")
#: Up to the 256 MiB transcript cap: a slow store must not fail the upload, and
#: the key is content-addressed, so a retried put writes the same bytes.
_CONNECT_TIMEOUT = 5
_READ_TIMEOUT = 120
_ATTEMPTS = 3
#: The object-store settings an upload needs; none has a default.
STORAGE_SETTINGS = (
    "STORAGE_S3_ENDPOINT",
    "STORAGE_ACCESS_KEY",
    "STORAGE_SECRET_KEY",
    "STORAGE_BUCKET",
)


class MissingStorageSetting(ValueError):
    """An object-store setting the upload needs is unset; the message names it, never a value."""


def upload_step_transcript(
    path: Path, prefix: str, register: Callable[[dict[str, Any]], Mapping[str, Any]]
) -> str:
    """Put the gzip, then register its checksum. A retry never overwrites registered bytes.

    The put is retried (three attempts in all) under the content-addressed key;
    registration is not, and an unconfirmed receipt raises. Every setting in
    ``STORAGE_SETTINGS`` must be set, the bucket included: the library names no
    bucket of its own. ``STORAGE_REGION`` defaults to ``us-east-1``.
    """
    import boto3
    from botocore.config import Config

    if (
        not prefix.startswith(_PREFIXES)
        or not prefix.endswith("/")
        or any(part in {"", ".", ".."} for part in prefix.rstrip("/").split("/"))
    ):
        raise ValueError("invalid transcript artifact prefix")
    if missing := [name for name in STORAGE_SETTINGS if not os.environ.get(name)]:
        raise MissingStorageSetting(f"transcript upload needs {', '.join(missing)} set")
    with path.open("rb") as content:
        digest = hashlib.file_digest(content, "sha256").hexdigest()
        size = os.fstat(content.fileno()).st_size
        content.seek(0)
        key = f"{prefix}transcripts/{digest}/transcript.jsonl.gz"
        client = boto3.client(
            "s3",
            endpoint_url=os.environ["STORAGE_S3_ENDPOINT"],
            aws_access_key_id=os.environ["STORAGE_ACCESS_KEY"],
            aws_secret_access_key=os.environ["STORAGE_SECRET_KEY"],
            region_name=os.environ.get("STORAGE_REGION", "us-east-1"),
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                connect_timeout=_CONNECT_TIMEOUT,
                read_timeout=_READ_TIMEOUT,
                retries={"total_max_attempts": _ATTEMPTS, "mode": "standard"},
            ),
        )
        try:
            trace_s3_client(client)
            client.put_object(
                Bucket=os.environ["STORAGE_BUCKET"],
                Key=key,
                Body=content,
                ContentType="application/gzip",
            )
        finally:
            client.close()
    receipt = register(
        {
            "storage_key": key,
            "filename": "transcript.jsonl.gz",
            "size_bytes": size,
            "artifact_type": "llm_transcript",
            "checksum": digest,
        }
    )
    if (
        receipt.get("status"),
        receipt.get("storage_key"),
        receipt.get("size_bytes"),
        receipt.get("checksum"),
    ) != ("registered", key, size, digest):
        raise ValueError("unconfirmed transcript registration")
    return str(receipt["artifact_id"])
