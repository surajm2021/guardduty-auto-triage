import boto3
import pytest
from moto import mock_aws

from triage import handler
from triage.remediation import QUARANTINE_GROUP, describe, isolate_instance

REGION = "eu-west-1"


@pytest.fixture
def ec2(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    with mock_aws():
        yield boto3.client("ec2", region_name=REGION)


@pytest.fixture
def instance(ec2):
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
    web_sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    inst = ec2.run_instances(
        ImageId=image, MinCount=1, MaxCount=1, SubnetId=subnet, SecurityGroupIds=[web_sg]
    )["Instances"][0]
    return {"id": inst["InstanceId"], "vpc": vpc, "sg": web_sg}


def _groups(ec2, instance_id):
    """Security groups set on the instance's network interfaces.

    Filters by group-id because that reflects the interface's own group set
    (moto also merges launch-time instance groups into the describe output).
    """
    candidates = {g["GroupId"] for g in ec2.describe_security_groups()["SecurityGroups"]}
    return {
        group_id
        for group_id in candidates
        if ec2.describe_network_interfaces(
            Filters=[
                {"Name": "attachment.instance-id", "Values": [instance_id]},
                {"Name": "group-id", "Values": [group_id]},
            ]
        )["NetworkInterfaces"]
    }


def test_dry_run_changes_nothing(ec2, instance):
    result = isolate_instance(ec2, instance["id"], "finding-1", mode="dry-run")

    assert result["quarantine_group"] == "(would be created)"
    assert result["previous_security_groups"] == [instance["sg"]]
    assert _groups(ec2, instance["id"]) == {instance["sg"]}
    assert "Dry run: would move" in describe(result)


def test_enforce_moves_instance_to_quarantine(ec2, instance):
    result = isolate_instance(ec2, instance["id"], "finding-1", mode="enforce")

    group_id = result["quarantine_group"]
    assert _groups(ec2, instance["id"]) == {group_id}
    [group] = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    assert group["GroupName"] == QUARANTINE_GROUP
    assert group["IpPermissions"] == []
    assert group["IpPermissionsEgress"] == []
    tags = {
        t["Key"]: t["Value"]
        for t in ec2.describe_tags(Filters=[{"Name": "resource-id", "Values": [instance["id"]]}])[
            "Tags"
        ]
    }
    assert tags["guardduty:previous-security-groups"] == instance["sg"]
    assert tags["guardduty:isolated-by-finding"] == "finding-1"


def test_quarantine_group_is_reused(ec2, instance):
    first = isolate_instance(ec2, instance["id"], "finding-1", mode="enforce")
    second = isolate_instance(ec2, instance["id"], "finding-2", mode="enforce")

    assert first["quarantine_group"] == second["quarantine_group"]


def test_off_and_invalid_modes(ec2, instance):
    assert isolate_instance(ec2, instance["id"], "f", mode="off") == {
        "action": "none",
        "mode": "off",
    }
    assert describe({"action": "none", "mode": "off"}) is None
    with pytest.raises(ValueError, match="unknown isolation mode"):
        isolate_instance(ec2, instance["id"], "f", mode="yolo")


def test_handler_isolates_high_instance_findings(ec2, instance, monkeypatch, make_event):
    posted = []
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("ISOLATION_MODE", "enforce")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(payload))
    event = make_event(
        severity=8,
        type="Backdoor:EC2/C&CActivity.B",
        resource={"resourceType": "Instance", "instanceDetails": {"instanceId": instance["id"]}},
    )

    result = handler.lambda_handler(event, None)

    assert result["containment"]["mode"] == "enforce"
    assert instance["sg"] not in _groups(ec2, instance["id"])
    assert "Isolated" in str(posted[0]["blocks"])


def test_handler_leaves_medium_findings_alone(ec2, instance, monkeypatch, ssh_event):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("ISOLATION_MODE", "enforce")
    monkeypatch.setattr(handler, "post", lambda url, payload: None)
    ssh_event["detail"]["resource"]["instanceDetails"]["instanceId"] = instance["id"]

    result = handler.lambda_handler(ssh_event, None)

    assert result["containment"] is None
    assert _groups(ec2, instance["id"]) == {instance["sg"]}
