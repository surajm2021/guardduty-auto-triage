import io
import json
import urllib.error
from email.message import Message

import boto3
import pytest
from moto import mock_aws

from triage import delivery, handler
from triage.delivery import DeliveryError, post, webhook_url


class FakeResponse:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(code, retry_after=None):
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return urllib.error.HTTPError("https://hooks.slack.test", code, "err", headers, io.BytesIO())


@pytest.fixture(autouse=True)
def reset_cache(monkeypatch):
    monkeypatch.setattr(delivery, "_cache", {})
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("SLACK_WEBHOOK_PARAMETER", raising=False)


def test_post_sends_json(monkeypatch):
    sent = {}

    def fake_urlopen(req, timeout):
        sent["body"] = json.loads(req.data)
        sent["type"] = req.headers["Content-type"]
        return FakeResponse()

    monkeypatch.setattr(delivery.urllib.request, "urlopen", fake_urlopen)

    assert post("https://hooks.slack.test/x", {"text": "hi"}) == 200
    assert sent == {"body": {"text": "hi"}, "type": "application/json"}


def test_post_retries_on_rate_limit(monkeypatch):
    calls, waits = [], []
    responses = [http_error(429, retry_after=3), http_error(503), FakeResponse()]

    def fake_urlopen(req, timeout):
        calls.append(1)
        r = responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    monkeypatch.setattr(delivery.urllib.request, "urlopen", fake_urlopen)

    assert post("https://hooks.slack.test/x", {}, sleep=waits.append) == 200
    assert len(calls) == 3
    assert waits == [3.0, 2.0]


def test_post_does_not_retry_client_errors(monkeypatch):
    def fake_urlopen(req, timeout):
        raise http_error(404)

    monkeypatch.setattr(delivery.urllib.request, "urlopen", fake_urlopen)

    with pytest.raises(DeliveryError, match="HTTP 404"):
        post("https://hooks.slack.test/x", {}, sleep=lambda s: None)


def test_webhook_url_from_env(monkeypatch):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/env")
    assert webhook_url() == "https://hooks.slack.test/env"


def test_webhook_url_from_ssm_is_cached(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("SLACK_WEBHOOK_PARAMETER", "/security/slack-webhook")
    with mock_aws():
        ssm = boto3.client("ssm", region_name="eu-west-1")
        ssm.put_parameter(
            Name="/security/slack-webhook",
            Value="https://hooks.slack.test/ssm",
            Type="SecureString",
        )
        assert webhook_url(ssm) == "https://hooks.slack.test/ssm"
        ssm.delete_parameter(Name="/security/slack-webhook")
        assert webhook_url(ssm) == "https://hooks.slack.test/ssm"


def test_webhook_url_requires_configuration():
    with pytest.raises(DeliveryError, match="SLACK_WEBHOOK_URL"):
        webhook_url()


def test_handler_posts_findings_above_threshold(monkeypatch, ssh_event):
    posted = []
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/env")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append((url, payload)))

    result = handler.lambda_handler(ssh_event, None)

    assert result["notified"] is True
    assert posted[0][0] == "https://hooks.slack.test/env"


def test_handler_skips_findings_below_threshold(monkeypatch, make_event):
    posted = []
    monkeypatch.setenv("MIN_SEVERITY", "7")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(payload))

    result = handler.lambda_handler(make_event(severity=5), None)

    assert result["notified"] is False
    assert posted == []


def test_webhook_url_for_named_parameter(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/env")
    with mock_aws():
        ssm = boto3.client("ssm", region_name="eu-west-1")
        ssm.put_parameter(
            Name="/team/slack", Value="https://hooks.slack.test/team", Type="SecureString"
        )

        assert webhook_url(ssm, parameter="/team/slack") == "https://hooks.slack.test/team"
        assert webhook_url(ssm) == "https://hooks.slack.test/env"
