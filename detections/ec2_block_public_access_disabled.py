# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Block on public images or snapshots turned off.

What it notices, what to check, what it can't see and the events it reads: ec2_block_public_access_disabled.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "ec2_block_public_access_disabled"
EVENT_NAMES = ["DisableImageBlockPublicAccess", "DisableSnapshotBlockPublicAccess", "EnableSnapshotBlockPublicAccess"]
DEFAULT_SEVERITY = "high"


def _weakened(record):
    state = str(record.deepget("requestParameters.EnableSnapshotBlockPublicAccessRequest.State")
                or record.deepget("requestParameters.State") or record.deepget("requestParameters.state") or "")
    return record.deepget("eventName") == "EnableSnapshotBlockPublicAccess" and state == "block-new-sharing"


def detect(record):
    return record.deepget("eventName") in ("DisableImageBlockPublicAccess", "DisableSnapshotBlockPublicAccess") or _weakened(record)


def severity(record):
    return "medium" if _weakened(record) else "high"


def target(record):
    return f"{record.deepget('recipientAccountId') or record.deepget('userIdentity.accountId') or '?'} ({record.deepget('awsRegion') or '?'})"


def title(record):
    if _weakened(record):
        return f"Block on public disk snapshots weakened in {target(record)}: those already public are public again"
    what = "machine images" if record.deepget("eventName") == "DisableImageBlockPublicAccess" else "disk snapshots"
    return f"Block on public {what} turned off in {target(record)}"


FRAMEWORKS = {"soc2": ["CC7.1", "CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1537"]
