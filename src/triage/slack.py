"""Build Slack Block Kit messages for findings."""

from triage.finding import Finding

EMOJI = {"Critical": ":rotating_light:", "High": ":red_circle:", "Medium": ":large_orange_circle:"}


def build_message(
    finding: Finding,
    containment: str | None = None,
    reason: str | None = None,
    ticket: dict | None = None,
) -> dict:
    emoji = EMOJI.get(finding.label, ":white_circle:")
    header = f"{emoji} {finding.label} GuardDuty finding ({finding.severity:g})"
    description = finding.description
    if len(description) > 600:
        description = description[:597] + "..."

    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": header[:150]}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*{finding.title}*"}},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Type*\n`{finding.type}`"},
                {
                    "type": "mrkdwn",
                    "text": f"*Resource*\n{finding.resource_type}: {finding.resource_id}",
                },
                {"type": "mrkdwn", "text": f"*Account*\n{finding.account_id}"},
                {"type": "mrkdwn", "text": f"*Region*\n{finding.region}"},
            ],
        },
        {"type": "section", "text": {"type": "mrkdwn", "text": description or "_no description_"}},
    ]
    if containment:
        blocks.append(
            {"type": "section", "text": {"type": "mrkdwn", "text": f":shield: {containment}"}}
        )
    if ticket and ticket.get("key"):
        text = f":ticket: Jira <{ticket['url']}|{ticket['key']}>"
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})
    elif ticket and ticket.get("error"):
        text = f":warning: Jira ticket could not be created: {ticket['error'][:300]}"
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})
    blocks.append(
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": (
                        f"{reason.capitalize()} | " if reason and reason != "new finding" else ""
                    )
                    + f"Seen {finding.count}x, last update {finding.updated_at} | "
                    f"<{finding.console_url}|Open in GuardDuty>",
                }
            ],
        }
    )
    return {"text": f"{finding.label} GuardDuty finding: {finding.title}", "blocks": blocks}
