import boto3
import pytest
from moto import mock_aws

from triage import dedup, handler
from triage.dedup import decide
from triage.finding import parse_event

T0 = 1_795_000_000.0
HOUR = 3600


@pytest.fixture
def table(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-1")
    monkeypatch.delenv("DEDUP_WINDOW_HOURS", raising=False)
    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="eu-west-1")
        tbl = ddb.create_table(
            TableName="guardduty-triage-dedup",
            KeySchema=[{"AttributeName": "finding_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "finding_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield tbl


def test_first_sighting_notifies_and_is_recorded(table, ssh_event):
    f = parse_event(ssh_event)

    decision = decide(table, f, now=T0)

    assert decision.notify and decision.reason == "new finding"
    item = table.get_item(Key={"finding_id": f.id})["Item"]
    assert int(item["last_notified_at"]) == int(T0)
    assert int(item["expires_at"]) == int(T0) + dedup.RETENTION_SECONDS


def test_repeat_within_window_is_skipped(table, ssh_event):
    f = parse_event(ssh_event)
    decide(table, f, now=T0)

    decision = decide(table, f, now=T0 + 2 * HOUR)

    assert not decision.notify
    assert decision.reason == "duplicate within window"


def test_reminder_after_window(table, ssh_event, monkeypatch):
    monkeypatch.setenv("DEDUP_WINDOW_HOURS", "4")
    f = parse_event(ssh_event)
    decide(table, f, now=T0)

    decision = decide(table, f, now=T0 + 5 * HOUR)

    assert decision.notify and decision.reason.startswith("reminder")


def test_severity_increase_notifies_immediately(table, make_event):
    decide(table, parse_event(make_event(severity=5)), now=T0)

    decision = decide(table, parse_event(make_event(severity=8)), now=T0 + 60)

    assert decision.notify
    assert decision.reason == "severity rose from 5 to 8"


def test_concurrent_invocation_does_not_double_notify(table, ssh_event, monkeypatch):
    f = parse_event(ssh_event)
    real_put = table.put_item

    def racing_put(**kwargs):
        # Another invocation records the same finding between our read and write.
        real_put(Item={**kwargs["Item"], "last_notified_at": int(T0) - 1})
        return real_put(**kwargs)

    monkeypatch.setattr(table, "put_item", racing_put)

    decision = decide(table, f, now=T0)

    assert not decision.notify
    assert "concurrently" in decision.reason


def test_handler_skips_duplicates(table, ssh_event, monkeypatch):
    posted = []
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setenv("ISOLATION_MODE", "off")
    monkeypatch.setattr(handler, "post", lambda url, payload: posted.append(payload))
    monkeypatch.setattr(handler, "table_from_env", lambda: table)

    first = handler.lambda_handler(ssh_event, None)
    second = handler.lambda_handler(ssh_event, None)

    assert first["notified"] and not second["notified"]
    assert second["dedup"] == "duplicate within window"
    assert len(posted) == 1


def test_dedup_is_off_without_table(monkeypatch):
    monkeypatch.delenv("DEDUP_TABLE", raising=False)
    assert dedup.table_from_env() is None
