"""Publish a step transcript under VMP's run-scoped prefix with existing credentials."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from seceng_common.worker_io import trace_s3_client


def upload_step_transcript(
    path: Path, prefix: str, register: Callable[[dict[str, Any]], Mapping[str, Any]]
) -> str:
    """Put the gzip, then register its checksum. A retry never overwrites registered bytes."""
    import boto3
    from botocore.config import Config

    if (
        not prefix.startswith("jobs/")
        or not prefix.endswith("/")
        or any(part in {"", ".", ".."} for part in prefix.rstrip("/").split("/"))
    ):
        raise ValueError("invalid transcript artifact prefix")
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
                connect_timeout=2,
                read_timeout=3,
                retries={"total_max_attempts": 1},
            ),
        )
        try:
            trace_s3_client(client)
            client.put_object(
                Bucket=os.environ.get("STORAGE_BUCKET", "vmp-pipeline-artifacts"),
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
