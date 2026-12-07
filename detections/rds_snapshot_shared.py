# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Database snapshot shared outside.

What it notices, what to check, what it can't see and the events it reads: rds_snapshot_shared.yml.
Exported from Owlwatch's detection library at v0.91.0, commit cc1629c."""

ID = "rds_snapshot_shared"
EVENT_NAMES = ["ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute"]
DEFAULT_SEVERITY = "high"


def _shared_to(record):
    if record.deepget("requestParameters.attributeName") != "restore":
        return []
    return record.deepget("requestParameters.valuesToAdd") or []


def detect(record):
    if record.deepget("eventName") not in EVENT_NAMES:
        return False
    return len(_shared_to(record)) > 0


def severity(record):
    return "critical" if "all" in _shared_to(record) else "high"


def title(record):
    snap = (record.deepget("requestParameters.dBSnapshotIdentifier")
            or record.deepget("requestParameters.dBClusterSnapshotIdentifier")
            or "a snapshot")
    targets = _shared_to(record)
    to = "PUBLIC" if "all" in targets else ", ".join(targets)
    return f"RDS snapshot {snap} shared to {to}"


FRAMEWORKS = {"soc2": ["CC6.7", "CC7.2"], "pci": ["10.4.1"], "cis_aws": ["2.2.3"]}
MITRE_ATTACK = ["T1537"]
