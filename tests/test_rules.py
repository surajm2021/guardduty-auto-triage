import json

import pytest

from triage import handler
from triage.finding import parse_event
from triage.rules import Match, Rules, RulesError, from_env, parse

RULES = {
    "suppress": [
        {"types": ["Recon:EC2/*"], "max_severity": 5},
        {"accounts": ["111111111111"], "resource_tags": {"Environment": "sandbox"}},
    ],
    "routes": [
        {"name": "critical", "min_severity": 7, "webhook_url": "https://hooks.slack.test/critical"},
        {"accounts": ["222222222222"], "webhook_parameter": "/payments/slack"},
    ],
}


@pytest.fixture
def finding(make_event):
    def _finding(**detail):
        return parse_event(make_event(**detail))

    return _finding


def instance_with_tags(**tags):
    return {
        "resourceType": "Instance",
        "instanceDetails": {
            "instanceId": "i-0abc",
            "tags": [{"key": k, "value": v} for k, v in tags.items()],
        },
    }


def test_resource_tags_are_parsed(finding):
    f = finding(resource=instance_with_tags(Environment="sandbox", Team="data"))

    assert f.resource_tags == {"Environment": "sandbox", "Team": "data"}


@pytest.mark.parametrize(
    ("detail", "suppressed"),
    [
        ({"type": "Recon:EC2/PortProbeUnprotectedPort", "severity": 2}, True),
        ({"type": "Recon:EC2/PortProbeUnprotectedPort", "severity": 6}, False),
        ({"type": "UnauthorizedAccess:EC2/SSHBruteForce", "severity": 2}, False),
        (
            {"accountId": "111111111111", "resource": instance_with_tags(Environment="sandbox")},
            True,
        ),
        ({"accountId": "111111111111", "resource": instance_with_tags(Environment="prod")}, False),
    ],
)
def test_suppression(finding, detail, suppressed):
    rules = parse(RULES)

    assert (rules.suppressed_by(finding(**detail)) is not None) is suppressed


def test_first_matching_route_wins(finding):
    rules = parse(RULES)

    assert rules.route_for(finding(severity=8, accountId="222222222222")).name == "critical"
    assert rules.route_for(finding(severity=5, accountId="222222222222")).webhook_parameter == (
        "/payments/slack"
    )
    assert rules.route_for(finding(severity=5, accountId="333333333333")) is None


def test_empty_match_matches_everything(finding):
    assert Match().matches(finding())


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ({"supress": []}, "unknown key"),
        ({"suppress": [{}]}, "would drop every finding"),
        ({"suppress": [{"type": "Recon:EC2/*"}]}, "unknown key"),
        ({"suppress": [{"types": "Recon:EC2/*"}]}, "must be a list"),
        ({"routes": [{"min_severity": 7}]}, "needs webhook_parameter"),
    ],
)
def test_invalid_rules_are_rejected(raw, message):
    with pytest.raises(RulesError, match=message):
        parse(raw)


def test_from_env(monkeypatch):
    monkeypatch.delenv("TRIAGE_RULES", raising=False)
    assert from_env() == Rules()

    monkeypatch.setenv("TRIAGE_RULES", json.dumps(RULES))
    assert len(from_env().routes) == 2

    monkeypatch.setenv("TRIAGE_RULES", "{not json")
    with pytest.raises(RulesError, match="not valid JSON"):
        from_env()


def test_handler_drops_suppressed_findings(monkeypatch, make_event):
    posted = []
    monkeypatch.setenv("TRIAGE_RULES", json.dumps(RULES))
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/default")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(url))

    result = handler.lambda_handler(
        make_event(type="Recon:EC2/PortProbeUnprotectedPort", severity=2), None
    )

    assert result["suppressed"] is True
    assert result["notified"] is False
    assert posted == []


def test_handler_uses_route_webhook(monkeypatch, make_event):
    posted = []
    monkeypatch.setenv("TRIAGE_RULES", json.dumps(RULES))
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/default")
    monkeypatch.setenv("ISOLATION_MODE", "off")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(url))

    handler.lambda_handler(make_event(severity=8), None)
    handler.lambda_handler(make_event(severity=5), None)

    assert posted == ["https://hooks.slack.test/critical", "https://hooks.slack.test/default"]
