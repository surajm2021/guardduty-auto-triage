import pytest

from triage.finding import parse_event, severity_label
from triage.slack import build_message


@pytest.mark.parametrize(
    ("severity", "label"),
    [
        (1.0, "Low"),
        (3.9, "Low"),
        (4.0, "Medium"),
        (6.9, "Medium"),
        (7.0, "High"),
        (8.9, "High"),
        (9.0, "Critical"),
        (10.0, "Critical"),
    ],
)
def test_severity_bands(severity, label):
    assert severity_label(severity) == label


def test_parse_instance_finding(ssh_event):
    f = parse_event(ssh_event)

    assert f.type == "UnauthorizedAccess:EC2/SSHBruteForce"
    assert f.resource_type == "Instance"
    assert f.resource_id == "i-0abc123def4567890"
    assert f.label == "Medium"
    assert f.count == 14
    assert f.console_url.startswith("https://eu-west-1.console.aws.amazon.com/guardduty/")
    assert f.console_url.endswith("fId=a2c5f3b1e9d84a7b9c1e6f0d2b3a4c5d")


def test_parse_access_key_finding(make_event):
    event = make_event(
        type="UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
        severity=8,
        resource={
            "resourceType": "AccessKey",
            "accessKeyDetails": {"userName": "deploy-role", "accessKeyId": "ASIAEXAMPLE"},
        },
    )

    f = parse_event(event)

    assert f.resource_id == "deploy-role (ASIAEXAMPLE)"
    assert f.label == "High"


def test_rejects_non_guardduty_events(ssh_event):
    ssh_event["source"] = "aws.securityhub"
    with pytest.raises(ValueError, match="not a GuardDuty event"):
        parse_event(ssh_event)


def test_slack_message_has_fields_and_console_link(ssh_event):
    msg = build_message(parse_event(ssh_event))

    assert msg["text"].startswith("Medium GuardDuty finding")
    fields = {f["text"].split("\n")[0] for f in msg["blocks"][2]["fields"]}
    assert fields == {"*Type*", "*Resource*", "*Account*", "*Region*"}
    assert "Open in GuardDuty" in msg["blocks"][-1]["elements"][0]["text"]


def test_long_descriptions_are_truncated(make_event):
    msg = build_message(parse_event(make_event(description="x" * 2000)))

    assert len(msg["blocks"][3]["text"]["text"]) == 600
