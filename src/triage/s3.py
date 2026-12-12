"""Opt-in containment for findings about S3 buckets exposed to the public.

When GuardDuty reports that a bucket has been opened to the internet (Block
Public Access turned off, or a policy or ACL granting public or anonymous
access), the fastest safe response is to turn S3 Block Public Access back on for
that bucket. That overrides any public ACL or bucket policy without deleting or
changing them, so nothing is lost and the change is easy to undo:

- the bucket's previous Block Public Access settings are saved in the
  ``guardduty:previous-public-access-block`` tag, and the finding ID in
  ``guardduty:public-access-blocked-by-finding``;
- existing tags are kept (S3 replaces the whole tag set on write, so they are
  read and merged first).

Buckets that are public on purpose, such as static website origins, can opt out
with the tag ``guardduty-triage:allow-public = true``.
"""

import logging

logger = logging.getLogger(__name__)

MODES = ("off", "dry-run", "enforce")

# Finding types that mean "this bucket is reachable by the public".
PUBLIC_EXPOSURE_TYPES = frozenset(
    {
        "Policy:S3/BucketBlockPublicAccessDisabled",
        "Policy:S3/BucketAnonymousAccessGranted",
        "Policy:S3/BucketPublicAccessGranted",
    }
)

ALLOW_PUBLIC_TAG = "guardduty-triage:allow-public"
PREVIOUS_TAG = "guardduty:previous-public-access-block"
FINDING_TAG = "guardduty:public-access-blocked-by-finding"

FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
BLOCK_ALL = {flag: True for flag in FLAGS}


def bucket_name(resource: dict) -> str:
    buckets = resource.get("s3BucketDetails") or []
    return buckets[0].get("name", "") if buckets else ""


def _current_block(s3, bucket: str) -> dict | None:
    """The bucket's Block Public Access settings, or None if none are set."""
    try:
        return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except s3.exceptions.ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchPublicAccessBlockConfiguration":
            return None
        raise


def _tags(s3, bucket: str) -> dict:
    try:
        tag_set = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    except s3.exceptions.ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchTagSet":
            return {}
        raise
    return {t["Key"]: t["Value"] for t in tag_set}


def encode_block(config: dict | None) -> str:
    """Tag-safe summary of Block Public Access settings (S3 tag values can't hold commas)."""
    if not config:
        return "none"
    return " ".join(f"{flag}={str(bool(config.get(flag))).lower()}" for flag in FLAGS)


def decode_block(value: str) -> dict | None:
    """Inverse of encode_block, for restoring the saved settings."""
    if value == "none":
        return None
    out = {}
    for part in value.split():
        flag, _, raw = part.partition("=")
        if flag in FLAGS:
            out[flag] = raw == "true"
    return out


def contain_bucket(
    s3, finding_type: str, resource: dict, finding_id: str, mode: str = "dry-run"
) -> dict:
    """Turn on Block Public Access for the bucket a public-exposure finding is about."""
    if mode not in MODES:
        raise ValueError(f"unknown S3 mode {mode!r}; expected one of {MODES}")
    if mode == "off":
        return {"action": "none", "mode": mode}

    bucket = bucket_name(resource)
    if finding_type not in PUBLIC_EXPOSURE_TYPES or not bucket:
        return {
            "action": "manual",
            "mode": mode,
            "bucket": bucket or None,
            "reason": f"{finding_type} is not a public-exposure finding this function contains",
        }

    tags = _tags(s3, bucket)
    if tags.get(ALLOW_PUBLIC_TAG, "").lower() == "true":
        return {
            "action": "skipped",
            "mode": mode,
            "bucket": bucket,
            "reason": f"bucket is tagged {ALLOW_PUBLIC_TAG}=true",
        }

    current = _current_block(s3, bucket)
    result = {
        "action": "block-public-access",
        "mode": mode,
        "bucket": bucket,
        "previous": encode_block(current),
    }
    if current and all(current.get(flag) for flag in FLAGS):
        result["action"] = "already-blocked"
        return result

    if mode == "enforce":
        tags[PREVIOUS_TAG] = result["previous"]
        tags[FINDING_TAG] = finding_id[:256]
        s3.put_bucket_tagging(
            Bucket=bucket,
            Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in sorted(tags.items())]},
        )
        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=BLOCK_ALL)
        logger.warning("turned on Block Public Access for bucket %s", bucket)
    return result


def describe(result: dict) -> str | None:
    """One line for the Slack message."""
    action = result.get("action")
    bucket = result.get("bucket")
    if action == "block-public-access":
        if result.get("mode") == "dry-run":
            return (
                f"Dry run: would turn on S3 Block Public Access for bucket {bucket} "
                f"(currently: {result['previous']})"
            )
        return (
            f"Turned on S3 Block Public Access for bucket {bucket}; previous settings saved in "
            f"tag {PREVIOUS_TAG}"
        )
    if action == "already-blocked":
        return f"Bucket {bucket} already blocks all public access; nothing changed"
    if action == "skipped":
        return f"Bucket {bucket} is tagged as intentionally public; left unchanged"
    if action == "manual":
        return f"Manual action needed: {result['reason']}"
    return None
