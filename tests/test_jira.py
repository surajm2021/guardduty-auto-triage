import base64
import io
import json
import urllib.error

import boto3
import pytest
from moto import mock_aws

from triage import handler, jira
from triage.finding import parse_event
from triage.jira import JiraConfig, JiraError, build_issue, create_issue, should_ticket

BASE = "https://acme.atlassian.net"
CREDS = {"email": "secops@example.com", "api_token": "token-123"}


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in (
        "JIRA_BASE_URL",
        "JIRA_PROJECT_KEY",
        "JIRA_CREDENTIALS_PARAMETER",
        "JIRA_ISSUE_TYPE",
        "JIRA_MIN_SEVERITY",
        "JIRA_LABELS",
        "JIRA_SET_PRIORITY",
    ):
        monkeypatch.delenv(key, raising=False)
    jira._credentials_cache.clear()


@pytest.fixture
def jira_env(monkeypatch):
    monkeypatch.setenv("JIRA_BASE_URL", BASE + "/")
    monkeypatch.setenv("JIRA_PROJECT_KEY", "SEC")
    monkeypatch.setenv("JIRA_CREDENTIALS_PARAMETER", "/security/jira")


def config(**overrides):
    return JiraConfig(
        base_url=BASE, project_key="SEC", credentials_parameter="/security/jira", **overrides
    )


class Response:
    def __init__(self, body):
        self.body = json.dumps(body).encode()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(code, body=b"", retry_after=None):
    import email.message

    headers = email.message.Message()
    if retry_after:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError(BASE, code, "error", headers, io.BytesIO(body))


def test_config_from_env(jira_env, monkeypatch):
    monkeypatch.setenv("JIRA_LABELS", "guardduty, security ,")
    monkeypatch.setenv("JIRA_SET_PRIORITY", "TRUE")
    cfg = JiraConfig.from_env()
    assert cfg.base_url == BASE
    assert cfg.labels == ("guardduty", "security")
    assert cfg.set_priority is True and cfg.min_severity == 7.0 and cfg.issue_type == "Task"


def test_jira_is_off_without_a_base_url():
    assert JiraConfig.from_env() is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"JIRA_BASE_URL": "http://acme.atlassian.net"},
        {"JIRA_PROJECT_KEY": ""},
        {"JIRA_CREDENTIALS_PARAMETER": ""},
    ],
)
def test_incomplete_config_is_an_error(jira_env, monkeypatch, overrides):
    for key, value in overrides.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(JiraError):
        JiraConfig.from_env()


def test_issue_body(ssh_event):
    finding = parse_event(ssh_event)
    body = build_issue(finding, config(set_priority=True))
    fields = body["fields"]

    assert fields["project"] == {"key": "SEC"}
    assert fields["issuetype"] == {"name": "Task"}
    assert fields["summary"].startswith(f"[GuardDuty {finding.label} {finding.severity:g}] ")
    assert fields["labels"] == ["guardduty", f"severity-{finding.label.lower()}"]
    assert fields["priority"] == {"name": jira.PRIORITIES[finding.label]}
    doc = fields["description"]
    assert doc["type"] == "doc" and doc["version"] == 1
    text = json.dumps(doc)
    assert finding.type in text and finding.id in text and finding.console_url in text


def test_summary_is_truncated_and_priority_optional(ssh_event):
    finding = parse_event(ssh_event)
    finding = finding.__class__(**{**finding.__dict__, "title": "x" * 400})
    fields = build_issue(finding, config())["fields"]
    assert len(fields["summary"]) == 255
    assert "priority" not in fields


def test_create_issue_sends_basic_auth(monkeypatch):
    seen = {}

    def urlopen(request, timeout):
        seen["url"] = request.full_url
        seen["auth"] = request.get_header("Authorization")
        seen["body"] = json.loads(request.data)
        return Response({"id": "10001", "key": "SEC-42"})

    monkeypatch.setattr(jira.urllib.request, "urlopen", urlopen)
    key = create_issue(config(), CREDS, {"fields": {}})

    assert key == "SEC-42"
    assert seen["url"] == f"{BASE}/rest/api/3/issue"
    assert base64.b64decode(seen["auth"].split()[1]).decode() == "secops@example.com:token-123"
    assert seen["body"] == {"fields": {}}


def test_create_issue_retries_rate_limits(monkeypatch):
    calls, sleeps = [], []

    def urlopen(request, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise http_error(429, retry_after="2")
        return Response({"key": "SEC-7"})

    monkeypatch.setattr(jira.urllib.request, "urlopen", urlopen)
    assert create_issue(config(), CREDS, {}, sleep=sleeps.append) == "SEC-7"
    assert sleeps == [2.0]


def test_create_issue_reports_client_errors(monkeypatch):
    def urlopen(request, timeout):
        raise http_error(400, b'{"errors":{"issuetype":"Specify a valid issue type"}}')

    monkeypatch.setattr(jira.urllib.request, "urlopen", urlopen)
    with pytest.raises(JiraError, match="HTTP 400.*valid issue type"):
        create_issue(config(), CREDS, {}, sleep=lambda s: None)


@pytest.mark.parametrize(
    ("severity", "reason", "expected"),
    [
        (8.0, None, True),
        (8.0, "new finding", True),
        (8.0, "reminder, seen 3x", False),
        (8.0, "severity rose from 5 to 8", False),
        (5.0, "new finding", False),
    ],
)
def test_should_ticket(ssh_event, severity, reason, expected):
    finding = parse_event(ssh_event)
    finding = finding.__class__(**{**finding.__dict__, "severity": severity})
    assert should_ticket(finding, config(), reason) is expected


@pytest.fixture
def ssm(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        client = boto3.client("ssm", region_name="us-east-1")
        client.put_parameter(Name="/security/jira", Type="SecureString", Value=json.dumps(CREDS))
        yield client


def test_credentials_are_read_once(ssm):
    assert jira.credentials(ssm, "/security/jira") == CREDS
    ssm.delete_parameter(Name="/security/jira")
    assert jira.credentials(ssm, "/security/jira") == CREDS  # cached


def test_bad_credentials_parameter(ssm):
    ssm.put_parameter(Name="/security/jira-bad", Type="SecureString", Value="just-a-token")
    with pytest.raises(JiraError, match="must hold"):
        jira.credentials(ssm, "/security/jira-bad")


def test_ticket_returns_link(jira_env, ssm, ssh_event, monkeypatch):
    monkeypatch.setattr(
        jira.urllib.request, "urlopen", lambda r, timeout: Response({"key": "SEC-9"})
    )
    finding = parse_event(ssh_event)
    finding = finding.__class__(**{**finding.__dict__, "severity": 8.0})

    assert jira.ticket(finding, "new finding", ssm) == {
        "key": "SEC-9",
        "url": f"{BASE}/browse/SEC-9",
    }


def test_ticket_failures_are_reported_not_raised(jira_env, ssm, ssh_event, monkeypatch):
    def urlopen(request, timeout):
        raise urllib.error.URLError("timed out")

    monkeypatch.setattr(jira.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(jira.time, "sleep", lambda s: None)
    finding = parse_event(ssh_event)
    finding = finding.__class__(**{**finding.__dict__, "severity": 8.0})

    result = jira.ticket(finding, None, ssm)
    assert "could not reach Jira" in result["error"]


def test_handler_links_the_ticket_in_slack(jira_env, ssm, make_event, monkeypatch):
    posted = []
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("ISOLATION_MODE", "off")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(payload))
    monkeypatch.setattr(
        jira.urllib.request, "urlopen", lambda r, timeout: Response({"key": "SEC-12"})
    )

    result = handler.lambda_handler(make_event(severity=8), None)

    assert result["ticket"] == {"key": "SEC-12", "url": f"{BASE}/browse/SEC-12"}
    assert f"<{BASE}/browse/SEC-12|SEC-12>" in json.dumps(posted[0])


def test_handler_reports_jira_failure_in_slack(jira_env, ssm, make_event, monkeypatch):
    posted = []
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("ISOLATION_MODE", "off")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(payload))

    def urlopen(request, timeout):
        raise http_error(401, b"unauthorized")

    monkeypatch.setattr(jira.urllib.request, "urlopen", urlopen)
    result = handler.lambda_handler(make_event(severity=8), None)

    assert "HTTP 401" in result["ticket"]["error"]
    assert "Jira ticket could not be created" in json.dumps(posted[0])
