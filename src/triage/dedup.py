"""Stop repeat notifications for the same finding.

GuardDuty re-publishes a finding every time it sees the activity again (the
`count` goes up), which can mean dozens of identical Slack messages for one
port scan. With DEDUP_TABLE set, a finding is notified:

- the first time it is seen,
- again if its severity goes up,
- otherwise at most once per DEDUP_WINDOW_HOURS (default 6) as a reminder.

State lives in a DynamoDB table keyed on finding_id, with a TTL so old
findings expire. Writes are conditional, so two concurrent invocations for
the same finding can't both notify.
"""

import os
import time
from dataclasses import dataclass

from botocore.exceptions import ClientError

from triage.finding import Finding

RETENTION_SECONDS = 30 * 24 * 3600


@dataclass(frozen=True)
class Decision:
    notify: bool
    reason: str


def _window_seconds() -> int:
    return int(float(os.environ.get("DEDUP_WINDOW_HOURS", "6")) * 3600)


def decide(table, finding: Finding, now: float | None = None) -> Decision:
    """Decide whether to notify, and record the notification if so."""
    now = time.time() if now is None else now
    item = table.get_item(Key={"finding_id": finding.id}, ConsistentRead=True).get("Item")

    if item is None:
        reason = "new finding"
    elif float(item["last_severity"]) < finding.severity:
        reason = f"severity rose from {float(item['last_severity']):g} to {finding.severity:g}"
    elif now - float(item["last_notified_at"]) >= _window_seconds():
        reason = f"reminder, seen {finding.count}x"
    else:
        return Decision(False, "duplicate within window")

    new_item = {
        "finding_id": finding.id,
        "last_notified_at": int(now),
        "last_severity": str(finding.severity),
        "last_count": finding.count,
        "type": finding.type,
        "expires_at": int(now) + RETENTION_SECONDS,
    }
    if item is None:
        condition = {"ConditionExpression": "attribute_not_exists(finding_id)"}
    else:
        condition = {
            "ConditionExpression": "last_notified_at = :previous",
            "ExpressionAttributeValues": {":previous": item["last_notified_at"]},
        }
    try:
        table.put_item(Item=new_item, **condition)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return Decision(False, "notified concurrently by another invocation")
        raise
    return Decision(True, reason)


def table_from_env():
    """The DynamoDB table named in DEDUP_TABLE, or None when dedup is off."""
    name = os.environ.get("DEDUP_TABLE", "").strip()
    if not name:
        return None
    import boto3

    return boto3.resource("dynamodb").Table(name)
