"""Parse the GuardDuty finding carried in an EventBridge event."""

from dataclasses import dataclass, field
from urllib.parse import quote

# GuardDuty severity bands (https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html)
BANDS = (
    (9.0, "Critical"),
    (7.0, "High"),
    (4.0, "Medium"),
    (0.0, "Low"),
)


def severity_label(severity: float) -> str:
    for floor, label in BANDS:
        if severity >= floor:
            return label
    return "Low"


@dataclass(frozen=True)
class Finding:
    id: str
    type: str
    title: str
    description: str
    severity: float
    account_id: str
    region: str
    resource_type: str
    resource_id: str
    count: int
    updated_at: str
    resource_tags: dict = field(default_factory=dict, compare=False, hash=False)
    resource_details: dict = field(default_factory=dict, compare=False, hash=False)

    @property
    def label(self) -> str:
        return severity_label(self.severity)

    @property
    def console_url(self) -> str:
        return (
            f"https://{self.region}.console.aws.amazon.com/guardduty/home"
            f"?region={self.region}#/findings?macros=current&fId={quote(self.id)}"
        )


def _resource_id(resource: dict) -> str:
    rtype = resource.get("resourceType", "")
    if rtype == "Instance":
        return resource.get("instanceDetails", {}).get("instanceId", "unknown")
    if rtype == "AccessKey":
        details = resource.get("accessKeyDetails", {})
        return f"{details.get('userName', '?')} ({details.get('accessKeyId', '?')})"
    if rtype == "S3Bucket":
        buckets = resource.get("s3BucketDetails") or [{}]
        return buckets[0].get("name", "unknown")
    if rtype == "EKSCluster":
        return resource.get("eksClusterDetails", {}).get("name", "unknown")
    return rtype or "unknown"


def parse_event(event: dict) -> Finding:
    """Build a Finding from an EventBridge "GuardDuty Finding" event."""
    if event.get("source") != "aws.guardduty":
        raise ValueError(f"not a GuardDuty event: source={event.get('source')!r}")
    d = event["detail"]
    resource = d.get("resource", {})
    return Finding(
        id=d["id"],
        type=d["type"],
        title=d.get("title", d["type"]),
        description=d.get("description", ""),
        severity=float(d["severity"]),
        account_id=d.get("accountId", event.get("account", "")),
        region=d.get("region", event.get("region", "")),
        resource_type=resource.get("resourceType", "unknown"),
        resource_id=_resource_id(resource),
        count=int(d.get("service", {}).get("count", 1)),
        updated_at=d.get("updatedAt", ""),
        resource_tags=_resource_tags(resource),
        resource_details=resource,
    )


def _resource_tags(resource: dict) -> dict:
    """GuardDuty reports instance tags as [{"key": ..., "value": ...}]."""
    tags = resource.get("instanceDetails", {}).get("tags") or []
    return {t.get("key", ""): t.get("value", "") for t in tags if t.get("key")}
