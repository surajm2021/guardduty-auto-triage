"""Opt-in containment for findings about leaked or misused AWS credentials.

- IAM user access keys (AKIA...) are deactivated, not deleted, so they can be
  re-enabled after investigation. The user is tagged with the finding ID.
- Role session credentials (ASIA...) can't be deactivated. Instead the role
  gets the inline policy AWS recommends for this case, which denies every
  action to sessions issued before now. New sessions still work, so the
  workload recovers as soon as it re-assumes the role.
- Root credentials are never touched automatically.
"""

import json
import logging
from datetime import UTC, datetime

logger = logging.getLogger(__name__)

REVOKE_POLICY_NAME = "AWSRevokeOlderSessions"
MODES = ("off", "dry-run", "enforce")


def revoke_policy(now: datetime) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Action": ["*"],
                    "Resource": ["*"],
                    "Condition": {
                        "DateLessThan": {"aws:TokenIssueTime": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
                    },
                }
            ],
        }
    )


def contain_credentials(
    iam, details: dict, finding_id: str, mode: str = "dry-run", now: datetime | None = None
) -> dict:
    """Contain the access key described by a finding's accessKeyDetails."""
    if mode not in MODES:
        raise ValueError(f"unknown credential mode {mode!r}; expected one of {MODES}")
    if mode == "off":
        return {"action": "none", "mode": mode}

    now = now or datetime.now(UTC)
    key_id = details.get("accessKeyId", "")
    user_type = details.get("userType", "")
    name = details.get("userName", "")

    if user_type == "Root":
        return {"action": "manual", "mode": mode, "reason": "root credentials need a human"}

    if user_type == "IAMUser" and key_id.startswith("AKIA"):
        result = {"action": "deactivate-key", "mode": mode, "user": name, "access_key_id": key_id}
        if mode == "enforce":
            iam.update_access_key(UserName=name, AccessKeyId=key_id, Status="Inactive")
            iam.tag_user(
                UserName=name,
                Tags=[{"Key": "guardduty:key-disabled-by-finding", "Value": finding_id[:256]}],
            )
            logger.warning("deactivated access key %s of %s", key_id, name)
        return result

    if user_type == "AssumedRole" and name:
        result = {
            "action": "revoke-sessions",
            "mode": mode,
            "role": name,
            "issued_before": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if mode == "enforce":
            iam.put_role_policy(
                RoleName=name, PolicyName=REVOKE_POLICY_NAME, PolicyDocument=revoke_policy(now)
            )
            logger.warning("revoked sessions of role %s issued before %s", name, now)
        return result

    return {
        "action": "manual",
        "mode": mode,
        "reason": f"unsupported credential type {user_type or 'unknown'}",
    }


def describe(result: dict) -> str | None:
    """One-line summary for the Slack message."""
    action, mode = result.get("action"), result.get("mode")
    prefix = "Dry run: would " if mode == "dry-run" else ""
    if action == "deactivate-key":
        verb = "deactivate" if prefix else "Deactivated"
        return f"{prefix}{verb} access key {result['access_key_id']} of IAM user {result['user']}"
    if action == "revoke-sessions":
        verb = "revoke" if prefix else "Revoked"
        return (
            f"{prefix}{verb} sessions of role {result['role']} issued before "
            f"{result['issued_before']} ({REVOKE_POLICY_NAME} policy)"
        )
    if action == "manual":
        return f"Needs manual action: {result['reason']}"
    return None
