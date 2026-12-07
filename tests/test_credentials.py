import json
from datetime import UTC, datetime

import boto3
import pytest
from moto import mock_aws

from triage import handler
from triage.credentials import REVOKE_POLICY_NAME, contain_credentials, describe

NOW = datetime(2026, 12, 5, 9, 30, tzinfo=UTC)
ASSUME = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


@pytest.fixture
def iam(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-1")
    with mock_aws():
        yield boto3.client("iam")


def user_with_key(iam, name="ci-deploy"):
    iam.create_user(UserName=name)
    return iam.create_access_key(UserName=name)["AccessKey"]["AccessKeyId"]


def test_enforce_deactivates_iam_user_key(iam):
    key = user_with_key(iam)
    details = {"accessKeyId": key, "userType": "IAMUser", "userName": "ci-deploy"}

    result = contain_credentials(iam, details, "finding-1", mode="enforce")

    status = iam.list_access_keys(UserName="ci-deploy")["AccessKeyMetadata"][0]["Status"]
    tags = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName="ci-deploy")["Tags"]}
    assert status == "Inactive"
    assert tags["guardduty:key-disabled-by-finding"] == "finding-1"
    assert describe(result) == f"Deactivated access key {key} of IAM user ci-deploy"


def test_dry_run_changes_nothing(iam):
    key = user_with_key(iam)
    details = {"accessKeyId": key, "userType": "IAMUser", "userName": "ci-deploy"}

    result = contain_credentials(iam, details, "finding-1", mode="dry-run")

    assert iam.list_access_keys(UserName="ci-deploy")["AccessKeyMetadata"][0]["Status"] == "Active"
    assert describe(result).startswith("Dry run: would deactivate access key")


def test_enforce_revokes_role_sessions(iam):
    iam.create_role(RoleName="app-server", AssumeRolePolicyDocument=ASSUME)
    details = {"accessKeyId": "ASIAEXAMPLE", "userType": "AssumedRole", "userName": "app-server"}

    result = contain_credentials(iam, details, "finding-2", mode="enforce", now=NOW)

    doc = iam.get_role_policy(RoleName="app-server", PolicyName=REVOKE_POLICY_NAME)[
        "PolicyDocument"
    ]
    if isinstance(doc, str):
        doc = json.loads(doc)
    statement = doc["Statement"][0]
    assert statement["Effect"] == "Deny"
    assert statement["Condition"]["DateLessThan"]["aws:TokenIssueTime"] == "2026-12-05T09:30:00Z"
    assert "issued before 2026-12-05T09:30:00Z" in describe(result)


def test_root_and_unknown_types_are_left_to_humans(iam):
    root = contain_credentials(iam, {"userType": "Root", "accessKeyId": "AKIAROOT"}, "f", "enforce")
    odd = contain_credentials(iam, {"userType": "FederatedUser"}, "f", "enforce")

    assert root["action"] == odd["action"] == "manual"
    assert describe(root) == "Needs manual action: root credentials need a human"


def test_invalid_mode(iam):
    with pytest.raises(ValueError, match="unknown credential mode"):
        contain_credentials(iam, {}, "f", mode="yolo")


def test_handler_contains_high_credential_findings(iam, monkeypatch, make_event):
    key = user_with_key(iam, "leaky")
    posted = []
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("CREDENTIAL_MODE", "enforce")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(payload))
    event = make_event(
        type="UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
        severity=8,
        resource={
            "resourceType": "AccessKey",
            "accessKeyDetails": {"accessKeyId": key, "userType": "IAMUser", "userName": "leaky"},
        },
    )

    result = handler.lambda_handler(event, None)

    assert result["containment"]["action"] == "deactivate-key"
    assert iam.list_access_keys(UserName="leaky")["AccessKeyMetadata"][0]["Status"] == "Inactive"
    assert "Deactivated access key" in json.dumps(posted[0])


def test_handler_ignores_credential_findings_below_threshold(iam, monkeypatch, make_event):
    key = user_with_key(iam, "quiet")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("CREDENTIAL_MODE", "enforce")
    monkeypatch.setattr(handler, "post", lambda url, payload: None)
    event = make_event(
        severity=5,
        resource={
            "resourceType": "AccessKey",
            "accessKeyDetails": {"accessKeyId": key, "userType": "IAMUser", "userName": "quiet"},
        },
    )

    assert handler.lambda_handler(event, None)["containment"] is None
    assert iam.list_access_keys(UserName="quiet")["AccessKeyMetadata"][0]["Status"] == "Active"
