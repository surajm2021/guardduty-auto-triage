"""Lambda entry point: `triage.handler.lambda_handler`.

Environment:
  SLACK_WEBHOOK_URL         webhook URL (fine for testing)
  SLACK_WEBHOOK_PARAMETER   name of an SSM SecureString holding the webhook (recommended)
  MIN_SEVERITY              only notify at or above this score (default 4.0, i.e. Medium+)
  ISOLATION_MODE            off | dry-run | enforce (default dry-run)
  ISOLATION_MIN_SEVERITY    isolate instances at or above this score (default 7.0, High+)
  TRIAGE_RULES              JSON suppression/routing rules (see docs/rules.md)
  DEDUP_TABLE               DynamoDB table for repeat-notification suppression (optional)
  DEDUP_WINDOW_HOURS        re-notify an unchanged finding at most this often (default 6)
  LOG_LEVEL                 default INFO
"""

import json
import logging
import os

from triage.dedup import decide, table_from_env
from triage.delivery import post, webhook_url
from triage.finding import Finding, parse_event
from triage.remediation import describe, isolate_instance
from triage.rules import Rules, from_env
from triage.slack import build_message

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


def contain(finding: Finding) -> dict | None:
    """Run instance isolation when the finding qualifies; otherwise return None."""
    mode = os.environ.get("ISOLATION_MODE", "dry-run")
    threshold = float(os.environ.get("ISOLATION_MIN_SEVERITY", "7.0"))
    if mode == "off" or finding.resource_type != "Instance" or finding.severity < threshold:
        return None
    import boto3

    ec2 = boto3.client("ec2", region_name=finding.region)
    try:
        return isolate_instance(ec2, finding.resource_id, finding.id, mode=mode)
    except Exception as exc:  # noqa: BLE001 - always still notify a human
        logger.exception("isolation of %s failed", finding.resource_id)
        return {"action": "failed", "mode": mode, "error": f"{type(exc).__name__}: {exc}"}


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

    if notify:
        note = describe(containment) if containment else None
        if containment and containment.get("action") == "failed":
            note = f"Isolation failed: {containment['error']}"
        url, route = destination(finding, rules)
        post(url, build_message(finding, containment=note, reason=dedup_reason))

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
    }
