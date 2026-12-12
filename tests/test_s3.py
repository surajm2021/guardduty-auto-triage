import json

import boto3
import pytest
from moto import mock_aws

from triage import handler
from triage.s3 import (
    ALLOW_PUBLIC_TAG,
    BLOCK_ALL,
    FINDING_TAG,
    PREVIOUS_TAG,
    contain_bucket,
    decode_block,
    describe,
    encode_block,
)

BUCKET = "acme-customer-exports"
PUBLIC = "Policy:S3/BucketAnonymousAccessGranted"


@pytest.fixture
def s3(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-1")
    with mock_aws():
        client = boto3.client("s3", region_name="eu-west-1")
        client.create_bucket(
            Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": "eu-west-1"}
        )
        yield client


def resource(bucket=BUCKET):
    return {
        "resourceType": "S3Bucket",
        "s3BucketDetails": [{"name": bucket, "type": "Destination"}],
    }


def tags(s3):
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=BUCKET)["TagSet"]}


def block(s3):
    return s3.get_public_access_block(Bucket=BUCKET)["PublicAccessBlockConfiguration"]


def test_enforce_blocks_public_access_and_keeps_existing_tags(s3):
    s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": [{"Key": "Team", "Value": "data"}]})

    result = contain_bucket(s3, PUBLIC, resource(), "f-123", mode="enforce")

    assert result == {
        "action": "block-public-access",
        "mode": "enforce",
        "bucket": BUCKET,
        "previous": "none",
    }
    assert block(s3) == BLOCK_ALL
    assert tags(s3) == {"Team": "data", PREVIOUS_TAG: "none", FINDING_TAG: "f-123"}


def test_enforce_records_partial_previous_settings(s3):
    s3.put_public_access_block(
        Bucket=BUCKET,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )

    result = contain_bucket(s3, "Policy:S3/BucketPublicAccessGranted", resource(), "f-9", "enforce")

    saved = tags(s3)[PREVIOUS_TAG]
    assert result["previous"] == saved
    assert decode_block(saved) == {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
    assert block(s3) == BLOCK_ALL


def test_dry_run_changes_nothing(s3):
    result = contain_bucket(s3, PUBLIC, resource(), "f-1", mode="dry-run")

    assert result["action"] == "block-public-access"
    assert describe(result).startswith("Dry run: would turn on S3 Block Public Access")
    with pytest.raises(s3.exceptions.ClientError):
        s3.get_public_access_block(Bucket=BUCKET)
    with pytest.raises(s3.exceptions.ClientError):
        s3.get_bucket_tagging(Bucket=BUCKET)


def test_intentionally_public_bucket_is_left_alone(s3):
    s3.put_bucket_tagging(
        Bucket=BUCKET, Tagging={"TagSet": [{"Key": ALLOW_PUBLIC_TAG, "Value": "True"}]}
    )

    result = contain_bucket(s3, PUBLIC, resource(), "f-2", mode="enforce")

    assert result["action"] == "skipped"
    assert "intentionally public" in describe(result)
    with pytest.raises(s3.exceptions.ClientError):
        s3.get_public_access_block(Bucket=BUCKET)


def test_already_blocked_bucket_is_not_rewritten(s3):
    s3.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration=BLOCK_ALL)

    result = contain_bucket(s3, PUBLIC, resource(), "f-3", mode="enforce")

    assert result["action"] == "already-blocked"
    with pytest.raises(s3.exceptions.ClientError):
        s3.get_bucket_tagging(Bucket=BUCKET)


def test_other_s3_findings_are_left_to_humans(s3):
    result = contain_bucket(
        s3, "Exfiltration:S3/AnomalousBehavior", resource(), "f-4", mode="enforce"
    )

    assert result["action"] == "manual"
    assert describe(result).startswith("Manual action needed")


def test_off_and_invalid_modes(s3):
    assert contain_bucket(s3, PUBLIC, resource(), "f", mode="off") == {
        "action": "none",
        "mode": "off",
    }
    with pytest.raises(ValueError):
        contain_bucket(s3, PUBLIC, resource(), "f", mode="maybe")


def test_encode_and_decode_round_trip():
    config = {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": True,
    }
    encoded = encode_block(config)
    assert "," not in encoded
    assert decode_block(encoded) == config
    assert encode_block(None) == "none" and decode_block("none") is None


def test_handler_blocks_public_bucket_on_high_finding(s3, monkeypatch, make_event):
    posted = []
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("S3_MODE", "enforce")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(payload))

    result = handler.lambda_handler(make_event(type=PUBLIC, severity=8, resource=resource()), None)

    assert result["containment"]["kind"] == "s3"
    assert result["containment"]["action"] == "block-public-access"
    assert block(s3) == BLOCK_ALL
    assert "Turned on S3 Block Public Access" in json.dumps(posted[0])


def test_handler_skips_bucket_findings_below_threshold(s3, monkeypatch, make_event):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("S3_MODE", "enforce")
    monkeypatch.setattr(handler, "post", lambda url, payload: None)

    event = make_event(
        type="Policy:S3/BucketBlockPublicAccessDisabled", severity=5, resource=resource()
    )

    assert handler.lambda_handler(event, None)["containment"] is None


def test_handler_reports_bucket_failures(s3, monkeypatch, make_event):
    posted = []
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("S3_MODE", "enforce")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(payload))

    event = make_event(type=PUBLIC, severity=8, resource=resource("no-such-bucket-here"))
    result = handler.lambda_handler(event, None)

    assert result["containment"]["action"] == "failed"
    assert "Bucket containment failed" in json.dumps(posted[0])
