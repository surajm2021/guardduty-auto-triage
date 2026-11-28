"""Lambda entry point: `triage.handler.lambda_handler`.

Environment:
  SLACK_WEBHOOK_URL         webhook URL (fine for testing)
  SLACK_WEBHOOK_PARAMETER   name of an SSM SecureString holding the webhook (recommended)
  MIN_SEVERITY              only notify at or above this score (default 4.0, i.e. Medium+)
  LOG_LEVEL                 default INFO
"""

import json
import logging
import os

from triage.delivery import post, webhook_url
from triage.finding import parse_event
from triage.slack import build_message

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


def lambda_handler(event, context):
    finding = parse_event(event)
    threshold = float(os.environ.get("MIN_SEVERITY", "4.0"))
    notify = finding.severity >= threshold

    if notify:
        post(webhook_url(), build_message(finding))

    logger.info(
        json.dumps(
            {
                "finding_id": finding.id,
                "type": finding.type,
                "severity": finding.severity,
                "label": finding.label,
                "resource": finding.resource_id,
                "notified": notify,
            }
        )
    )
    return {"finding_id": finding.id, "label": finding.label, "notified": notify}
