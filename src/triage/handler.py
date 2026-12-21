"""Lambda entry point: `triage.handler.lambda_handler`.

Environment:
  SLACK_WEBHOOK_URL         webhook URL (fine for testing)
  SLACK_WEBHOOK_PARAMETER   name of an SSM SecureString holding the webhook (recommended)
  MIN_SEVERITY              only notify at or above this score (default 4.0, i.e. Medium+)
  ISOLATION_MODE            off | dry-run | enforce (default dry-run)
  ISOLATION_MIN_SEVERITY    isolate instances at or above this score (default 7.0, High+)
  CREDENTIAL_MODE           off | dry-run | enforce for leaked access keys (default dry-run)
  CREDENTIAL_MIN_SEVERITY   contain credentials at or above this score (default 7.0, High+)
  S3_MODE                   off | dry-run | enforce for publicly exposed buckets (default dry-run)
  S3_MIN_SEVERITY           contain buckets at or above this score (default 7.0, High+)
  TRIAGE_RULES              JSON suppression/routing rules (see docs/rules.md)
  DEDUP_TABLE               DynamoDB table for repeat-notification suppression (optional)
  DEDUP_WINDOW_HOURS        re-notify an unchanged finding at most this often (default 6)
  JIRA_*                    optional Jira tickets for serious findings (see triage/jira.py)
  LOG_LEVEL                 default INFO
"""

import json
import logging
import os

from triage.credentials import contain_credentials
from triage.credentials import describe as describe_credentials
from triage.dedup import decide, table_from_env
from triage.delivery import post, webhook_url
from triage.finding import Finding, parse_event
from triage.jira import ticket as jira_ticket
from triage.remediation import describe as describe_isolation
from triage.remediation import isolate_instance
from triage.rules import Rules, from_env
from triage.s3 import contain_bucket
from triage.s3 import describe as describe_bucket
from triage.slack import build_message

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


def _guarded(kind: str, mode: str, resource: str, action) -> dict:
    """Run a containment action; failures are reported, never raised, so a human is still told."""
    try:
        result = action()
    except Exception as exc:  # noqa: BLE001 - always still notify a human
        logger.exception("%s containment of %s failed", kind, resource)
        result = {"action": "failed", "mode": mode, "error": f"{type(exc).__name__}: {exc}"}
    result["kind"] = kind
    return result


def contain(finding: Finding) -> dict | None:
    """Isolate instances, contain credentials or block public buckets when the finding qualifies."""
    import boto3

    if finding.resource_type == "Instance":
        mode = os.environ.get("ISOLATION_MODE", "dry-run")
        threshold = float(os.environ.get("ISOLATION_MIN_SEVERITY", "7.0"))
        if mode == "off" or finding.severity < threshold:
            return None
        ec2 = boto3.client("ec2", region_name=finding.region)
        return _guarded(
            "instance",
            mode,
            finding.resource_id,
            lambda: isolate_instance(ec2, finding.resource_id, finding.id, mode=mode),
        )

    if finding.resource_type == "AccessKey":
        mode = os.environ.get("CREDENTIAL_MODE", "dry-run")
        threshold = float(os.environ.get("CREDENTIAL_MIN_SEVERITY", "7.0"))
        if mode == "off" or finding.severity < threshold:
            return None
        details = finding.resource_details.get("accessKeyDetails", {})
        iam = boto3.client("iam")
        return _guarded(
            "credentials",
            mode,
            finding.resource_id,
            lambda: contain_credentials(iam, details, finding.id, mode=mode),
        )

    if finding.resource_type == "S3Bucket":
        mode = os.environ.get("S3_MODE", "dry-run")
        threshold = float(os.environ.get("S3_MIN_SEVERITY", "7.0"))
        if mode == "off" or finding.severity < threshold:
            return None
        s3 = boto3.client("s3", region_name=finding.region)
        return _guarded(
            "s3",
            mode,
            finding.resource_id,
            lambda: contain_bucket(
                s3, finding.type, finding.resource_details, finding.id, mode=mode
            ),
        )

    return None


FAILURE_LABELS = {
    "instance": "Isolation",
    "credentials": "Credential containment",
    "s3": "Bucket containment",
}


def containment_note(result: dict | None) -> str | None:
    if not result:
        return None
    if result.get("action") == "failed":
        label = FAILURE_LABELS.get(result.get("kind"), "Containment")
        return f"{label} failed: {result['error']}"
    if result.get("kind") == "instance":
        return describe_isolation(result)
    if result.get("kind") == "s3":
        return describe_bucket(result)
    return describe_credentials(result)


def destination(finding: Finding, rules: Rules) -> tuple[str, str]:
    """Webhook URL for this finding and the name of the route that chose it."""
    route = rules.route_for(finding)
    if route is None:
        return webhook_url(), "default"
    if route.webhook_url:
        return route.webhook_url, route.name
    return webhook_url(parameter=route.webhook_parameter), route.name


def lambda_handler(event, context):
    finding = parse_event(event)
    rules = from_env()

    suppressed_by = rules.suppressed_by(finding)
    if suppressed_by is not None:
        logger.info(json.dumps({"finding_id": finding.id, "suppressed_by": suppressed_by}))
        return {
            "finding_id": finding.id,
            "label": finding.label,
            "suppressed": True,
            "notified": False,
            "dedup": None,
            "containment": None,
        }

    threshold = float(os.environ.get("MIN_SEVERITY", "4.0"))
    notify = finding.severity >= threshold
    dedup_reason = None
    table = table_from_env() if notify else None
    if table is not None:
        decision = decide(table, finding)
        notify, dedup_reason = decision.notify, decision.reason

    duplicate = dedup_reason is not None and not notify
    containment = None if duplicate else contain(finding)
    route = None
    ticket = None

    if notify:
        ticket = jira_ticket(finding, dedup_reason)
        note = containment_note(containment)
        url, route = destination(finding, rules)
        post(url, build_message(finding, containment=note, reason=dedup_reason, ticket=ticket))

    logger.info(
        json.dumps(
            {
                "finding_id": finding.id,
                "type": finding.type,
                "severity": finding.severity,
                "label": finding.label,
                "resource": finding.resource_id,
                "notified": notify,
                "route": route,
                "dedup": dedup_reason,
                "containment": containment,
                "ticket": ticket,
            }
        )
    )
    return {
        "finding_id": finding.id,
        "label": finding.label,
        "suppressed": False,
        "notified": notify,
        "route": route,
        "dedup": dedup_reason,
        "containment": containment,
        "ticket": ticket,
    }
