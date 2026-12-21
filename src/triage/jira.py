"""Open a Jira ticket for serious findings, so they're tracked to closure.

Slack is good at getting attention and bad at follow-up. For findings at or above
JIRA_MIN_SEVERITY (default 7.0, High and Critical), the function also creates an
issue through the Jira Cloud REST API (v3) and links it from the Slack message.

Only new findings get a ticket: with deduplication on, reminders and severity
increases for a finding that already has one are not ticketed again.

Environment:
  JIRA_BASE_URL               https://your-site.atlassian.net (Jira is off when unset)
  JIRA_PROJECT_KEY            project for the issues, e.g. SEC
  JIRA_CREDENTIALS_PARAMETER  SSM SecureString holding {"email": "...", "api_token": "..."}
  JIRA_ISSUE_TYPE             default Task
  JIRA_MIN_SEVERITY           default 7.0
  JIRA_LABELS                 comma-separated, default guardduty
  JIRA_SET_PRIORITY           "true" to map severity bands to Highest/High/Medium/Low
"""

from __future__ import annotations

import base64
import json
import logging
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from triage.finding import Finding

logger = logging.getLogger(__name__)

PRIORITIES = {"Critical": "Highest", "High": "High", "Medium": "Medium", "Low": "Low"}

# SSM parameter name -> credentials, cached for the life of the Lambda container.
_credentials_cache: dict[str, dict] = {}


class JiraError(RuntimeError):
    pass


@dataclass(frozen=True)
class JiraConfig:
    base_url: str
    project_key: str
    credentials_parameter: str
    issue_type: str = "Task"
    min_severity: float = 7.0
    labels: tuple[str, ...] = field(default_factory=lambda: ("guardduty",))
    set_priority: bool = False

    @classmethod
    def from_env(cls) -> JiraConfig | None:
        base = os.environ.get("JIRA_BASE_URL", "").rstrip("/")
        if not base:
            return None
        project = os.environ.get("JIRA_PROJECT_KEY", "")
        parameter = os.environ.get("JIRA_CREDENTIALS_PARAMETER", "")
        if not base.startswith("https://") or not project or not parameter:
            raise JiraError(
                "Jira needs an https JIRA_BASE_URL, JIRA_PROJECT_KEY and JIRA_CREDENTIALS_PARAMETER"
            )
        labels = tuple(
            label.strip()
            for label in os.environ.get("JIRA_LABELS", "guardduty").split(",")
            if label.strip()
        )
        return cls(
            base_url=base,
            project_key=project,
            credentials_parameter=parameter,
            issue_type=os.environ.get("JIRA_ISSUE_TYPE", "Task"),
            min_severity=float(os.environ.get("JIRA_MIN_SEVERITY", "7.0")),
            labels=labels,
            set_priority=os.environ.get("JIRA_SET_PRIORITY", "false").lower() == "true",
        )


def credentials(ssm_client, parameter: str) -> dict:
    """Read {"email", "api_token"} from an SSM SecureString (cached)."""
    if parameter not in _credentials_cache:
        raw = ssm_client.get_parameter(Name=parameter, WithDecryption=True)["Parameter"]["Value"]
        try:
            value = json.loads(raw)
            if not value.get("email") or not value.get("api_token"):
                raise ValueError
        except (ValueError, AttributeError) as exc:
            raise JiraError(f'{parameter} must hold {{"email": ..., "api_token": ...}}') from exc
        _credentials_cache[parameter] = value
    return _credentials_cache[parameter]


def _paragraph(*parts: dict) -> dict:
    return {"type": "paragraph", "content": list(parts)}


def _text(text: str, bold: bool = False, link: str | None = None) -> dict:
    node: dict = {"type": "text", "text": text}
    marks = []
    if bold:
        marks.append({"type": "strong"})
    if link:
        marks.append({"type": "link", "attrs": {"href": link}})
    if marks:
        node["marks"] = marks
    return node


def build_issue(finding: Finding, config: JiraConfig) -> dict:
    """Request body for POST /rest/api/3/issue, with an Atlassian Document Format description."""
    summary = f"[GuardDuty {finding.label} {finding.severity:g}] {finding.title}"
    rows = [
        ("Type", finding.type),
        ("Resource", f"{finding.resource_type}: {finding.resource_id}"),
        ("Account", finding.account_id),
        ("Region", finding.region),
        ("Severity", f"{finding.label} ({finding.severity:g})"),
        ("Finding ID", finding.id),
    ]
    content = [_paragraph(_text(f"{label}: ", bold=True), _text(value)) for label, value in rows]
    content.append(_paragraph(_text(finding.description[:3000])))
    content.append(
        _paragraph(_text("Open the finding in the GuardDuty console", link=finding.console_url))
    )
    fields: dict = {
        "project": {"key": config.project_key},
        "issuetype": {"name": config.issue_type},
        # Jira rejects summaries over 255 characters.
        "summary": summary[:255],
        "description": {"type": "doc", "version": 1, "content": content},
        "labels": list(config.labels) + [f"severity-{finding.label.lower()}"],
    }
    if config.set_priority:
        fields["priority"] = {"name": PRIORITIES.get(finding.label, "Medium")}
    return {"fields": fields}


def create_issue(
    config: JiraConfig,
    creds: dict,
    body: dict,
    attempts: int = 3,
    timeout: float = 10.0,
    sleep=time.sleep,
) -> str:
    """Create the issue and return its key, retrying rate limits and server errors."""
    token = base64.b64encode(f"{creds['email']}:{creds['api_token']}".encode()).decode()
    data = json.dumps(body).encode()
    delay = 1.0
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(
            f"{config.base_url}/rest/api/3/issue",
            data=data,
            method="POST",
            headers={
                "Authorization": f"Basic {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read())["key"]
        except urllib.error.HTTPError as exc:
            if exc.code != 429 and exc.code < 500 or attempt == attempts:
                detail = exc.read().decode(errors="replace")[:300]
                raise JiraError(f"Jira returned HTTP {exc.code}: {detail}") from exc
            wait = float(exc.headers.get("Retry-After", delay)) if exc.headers else delay
        except urllib.error.URLError as exc:
            if attempt == attempts:
                raise JiraError(f"could not reach Jira: {exc.reason}") from exc
            wait = delay
        logger.warning("Jira attempt %d failed, retrying in %.1fs", attempt, wait)
        sleep(wait)
        delay *= 2
    raise JiraError("unreachable")


def should_ticket(finding: Finding, config: JiraConfig, dedup_reason: str | None) -> bool:
    """New findings at or above the threshold; never reminders or escalations of a ticketed one."""
    return finding.severity >= config.min_severity and dedup_reason in (None, "new finding")


def ticket(finding: Finding, dedup_reason: str | None, ssm_client=None) -> dict | None:
    """Create a ticket when Jira is configured and the finding qualifies.

    Returns {"key", "url"} on success, {"error"} on failure, or None when no ticket
    was needed. Never raises: a Jira outage must not stop the Slack alert.
    """
    try:
        config = JiraConfig.from_env()
        if config is None or not should_ticket(finding, config, dedup_reason):
            return None
        if ssm_client is None:
            import boto3

            ssm_client = boto3.client("ssm")
        key = create_issue(
            config,
            credentials(ssm_client, config.credentials_parameter),
            build_issue(finding, config),
        )
        return {"key": key, "url": f"{config.base_url}/browse/{key}"}
    except Exception as exc:  # noqa: BLE001 - report, never block the alert
        logger.exception("Jira ticket for %s failed", finding.id)
        return {"error": f"{type(exc).__name__}: {exc}"}
