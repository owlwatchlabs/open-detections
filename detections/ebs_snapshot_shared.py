# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Disk snapshot shared outside.

What it notices, what to check, what it can't see and the events it reads: ebs_snapshot_shared.yml.
Exported from Owlwatch's detection library at v0.89.0, commit 054b0f0."""

ID = "ebs_snapshot_shared"
EVENT_NAMES = ["ModifySnapshotAttribute"]
DEFAULT_SEVERITY = "high"


def _added_grants(record):
    rp = record.deepget("requestParameters") or {}
    cvp = rp.get("createVolumePermission") or {}
    add = cvp.get("add")
    if add is None:
        return []
    if isinstance(add, dict):
        items = add.get("items")
        add = items if items is not None else [add]
    if isinstance(add, dict):
        add = [add]
    return [g for g in (add or []) if isinstance(g, dict)]


def detect(record):
    if record.deepget("eventName") != "ModifySnapshotAttribute":
        return False
    for g in _added_grants(record):
        if g.get("group") == "all" or g.get("userId"):
            return True
    return False


def target(record):
    return record.deepget("requestParameters.snapshotId")


def severity(record):
    for g in _added_grants(record):
        if g.get("group") == "all":
            return "critical"
    return "high"


def title(record):
    return f"EBS snapshot shared externally: {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC6.6", "CC6.7", "CC7.1", "CC7.2"], "pci": ["1.4.2", "10.4.1"]}
MITRE_ATTACK = ["T1537"]
