"""The transcript upload helper: key layout, retries, prefixes and the receipt check."""

import hashlib

import pytest

from seceng_common.transcript import artifact


class _Client:
    def __init__(self, calls, **kwargs):
        self.calls = calls
        calls.append(("client", kwargs))

    def put_object(self, **kwargs):
        self.calls.append(("put", {**kwargs, "Body": kwargs["Body"].read()}))

    def close(self):
        self.calls.append(("close", {}))


@pytest.fixture
def store(monkeypatch):
    import boto3

    calls = []
    monkeypatch.setattr(boto3, "client", lambda _service, **kwargs: _Client(calls, **kwargs))
    monkeypatch.setattr(artifact, "trace_s3_client", lambda client: None)
    for name, value in {
        "STORAGE_S3_ENDPOINT": "https://s3.invalid",
        "STORAGE_ACCESS_KEY": "fixture-access",
        "STORAGE_SECRET_KEY": "fixture-secret",
        "STORAGE_BUCKET": "fixture-bucket",
    }.items():
        monkeypatch.setenv(name, value)
    return calls


@pytest.mark.parametrize("prefix", ["jobs/j/runs/r/steps/s/", "intake/cycle-1/batch-2/"])
def test_a_transcript_is_put_under_its_digest_and_registered(tmp_path, store, prefix):
    path = tmp_path / "transcript.jsonl.gz"
    path.write_bytes(b"fixture-bytes")
    digest = hashlib.sha256(b"fixture-bytes").hexdigest()
    key = f"{prefix}transcripts/{digest}/transcript.jsonl.gz"
    seen = []

    def register(body):
        seen.append(body)
        return {
            "status": "registered",
            "storage_key": key,
            "size_bytes": 13,
            "checksum": digest,
            "artifact_id": "a1",
        }

    assert artifact.upload_step_transcript(path, prefix, register) == "a1"
    (_, client), (_, put), _close = store
    config = client["config"]
    assert (config.connect_timeout, config.read_timeout) == (5, 120)
    assert config.retries == {"total_max_attempts": 3, "mode": "standard"}
    assert (put["Bucket"], put["Key"], put["Body"]) == ("fixture-bucket", key, b"fixture-bytes")
    assert seen == [
        {
            "storage_key": key,
            "filename": "transcript.jsonl.gz",
            "size_bytes": 13,
            "artifact_type": "llm_transcript",
            "checksum": digest,
        }
    ]


@pytest.mark.parametrize("prefix", ["other/x/", "jobs/x", "jobs/../x/", "intake//x/"])
def test_a_prefix_outside_vmps_layout_is_refused_before_any_upload(tmp_path, store, prefix):
    path = tmp_path / "t.gz"
    path.write_bytes(b"x")
    with pytest.raises(ValueError, match="prefix"):
        artifact.upload_step_transcript(path, prefix, lambda body: {})
    assert store == []


def test_an_unconfirmed_registration_raises(tmp_path, store):
    path = tmp_path / "t.gz"
    path.write_bytes(b"x")
    with pytest.raises(ValueError, match="unconfirmed"):
        artifact.upload_step_transcript(path, "jobs/j/", lambda body: {"status": "registered"})


@pytest.mark.parametrize("unset", artifact.STORAGE_SETTINGS)
def test_every_storage_setting_is_required_and_named_before_any_upload(
    tmp_path, store, monkeypatch, unset
):
    # The bucket has no default either: a public library names no bucket of its own.
    path = tmp_path / "t.gz"
    path.write_bytes(b"x")
    monkeypatch.delenv(unset)
    with pytest.raises(artifact.MissingStorageSetting, match=f"needs {unset} set") as raised:
        artifact.upload_step_transcript(path, "jobs/j/", lambda body: {})
    assert store == [] and "fixture" not in str(raised.value)
