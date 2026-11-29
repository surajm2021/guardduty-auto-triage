"""Opt-in containment: move a compromised instance into a quarantine security group.

The quarantine group has no inbound and no outbound rules. Every network
interface of the instance is switched to it, and the previous groups are kept
in a tag so the change can be reverted after investigation.

Note that security group changes do not cut connections that are already
tracked; for active sessions, also consider a NACL change or stopping the
instance.
"""

import logging

logger = logging.getLogger(__name__)

QUARANTINE_GROUP = "guardduty-quarantine"
MODES = ("off", "dry-run", "enforce")


def _find_quarantine_group(ec2, vpc_id: str) -> str | None:
    groups = ec2.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": [QUARANTINE_GROUP]},
        ]
    )["SecurityGroups"]
    return groups[0]["GroupId"] if groups else None


def _create_quarantine_group(ec2, vpc_id: str) -> str:
    group_id = ec2.create_security_group(
        GroupName=QUARANTINE_GROUP,
        Description="No inbound or outbound traffic. Used by guardduty-auto-triage.",
        VpcId=vpc_id,
    )["GroupId"]
    # New groups come with allow-all egress; remove whatever rules were added.
    [group] = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    if group.get("IpPermissionsEgress"):
        ec2.revoke_security_group_egress(
            GroupId=group_id, IpPermissions=group["IpPermissionsEgress"]
        )
    return group_id


def isolate_instance(ec2, instance_id: str, finding_id: str, mode: str = "dry-run") -> dict:
    """Isolate an instance. In dry-run mode, report what would change without changing it."""
    if mode not in MODES:
        raise ValueError(f"unknown isolation mode {mode!r}; expected one of {MODES}")
    if mode == "off":
        return {"action": "none", "mode": mode}

    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    instance = reservations[0]["Instances"][0]
    vpc_id = instance["VpcId"]
    enis = [eni["NetworkInterfaceId"] for eni in instance.get("NetworkInterfaces", [])]
    previous = sorted({g["GroupId"] for g in instance.get("SecurityGroups", [])})
    group_id = _find_quarantine_group(ec2, vpc_id)

    result = {
        "action": "isolate",
        "mode": mode,
        "instance_id": instance_id,
        "network_interfaces": enis,
        "previous_security_groups": previous,
    }
    if mode == "dry-run":
        result["quarantine_group"] = group_id or "(would be created)"
        logger.info("dry run: would isolate %s (%s)", instance_id, ", ".join(enis))
        return result

    group_id = group_id or _create_quarantine_group(ec2, vpc_id)
    for eni in enis:
        ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, Groups=[group_id])
    ec2.create_tags(
        Resources=[instance_id],
        Tags=[
            {"Key": "guardduty:isolated-by-finding", "Value": finding_id[:256]},
            {"Key": "guardduty:previous-security-groups", "Value": ",".join(previous)[:256]},
        ],
    )
    logger.warning("isolated %s into %s", instance_id, group_id)
    result["quarantine_group"] = group_id
    return result


def describe(result: dict) -> str | None:
    """One-line summary for the Slack message."""
    if result.get("action") != "isolate":
        return None
    if result["mode"] == "dry-run":
        return (
            f"Dry run: would move {result['instance_id']} to `{QUARANTINE_GROUP}` "
            f"(currently {', '.join(result['previous_security_groups']) or 'no groups'})"
        )
    return (
        f"Isolated {result['instance_id']} in `{result['quarantine_group']}`; previous groups "
        f"saved in tag guardduty:previous-security-groups"
    )
