# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Database opened or its password replaced.

What it notices, what to check, what it can't see and the events it reads: database_exposed.yml.
Exported from Owlwatch's detection library at v0.85.0, commit 84e7945."""

ID = "database_exposed"
EVENT_NAMES = ["ModifyDBInstance", "ModifyDBCluster", "ModifyCluster", "DeleteDBInstance", "DeleteDBCluster"]
DEFAULT_SEVERITY = "high"
_SKIPPED_SERVICES = {"cloudformation.amazonaws.com"}
_SOURCES = {"rds.amazonaws.com", "redshift.amazonaws.com"}


def _true(value):
    return value is True or str(value).lower() == "true"


def _false(value):
    return value is False or str(value).lower() == "false"


def _changes(record):
    name, rp = record.deepget("eventName"), record.deepget("requestParameters") or {}
    if not isinstance(rp, dict):
        return []
    found = []
    if name in ("ModifyDBInstance", "ModifyDBCluster", "ModifyCluster"):
        if _true(rp.get("publiclyAccessible")):
            found.append(("made publicly accessible", "high"))
        if "masterUserPassword" in rp:
            found.append(("master password replaced", "high"))
        if name != "ModifyCluster" and _false(rp.get("deletionProtection")):
            found.append(("deletion protection turned off", "medium"))
    elif name in ("DeleteDBInstance", "DeleteDBCluster") and _true(rp.get("skipFinalSnapshot")):
        found.append(("deleted with no final snapshot", "high"))
    return found


def detect(record):
    if record.deepget("eventName") not in EVENT_NAMES or record.deepget("eventSource") not in (None, *_SOURCES):
        return False
    if record.deepget("userIdentity.invokedBy") in _SKIPPED_SERVICES:
        return False
    return bool(_changes(record))


def severity(record):
    found = _changes(record)
    return "high" if any(s == "high" for _, s in found) else "medium" if found else DEFAULT_SEVERITY


def target(record):
    return (record.deepget("requestParameters.dBInstanceIdentifier") or record.deepget("requestParameters.dBClusterIdentifier")
            or record.deepget("requestParameters.clusterIdentifier"))


def title(record):
    found = _changes(record)
    kind = "Redshift cluster" if record.deepget("eventName") == "ModifyCluster" else "Database"
    said = ", ".join(s for s, _ in found) or "changed"
    return f"{kind} {target(record) or '(not said)'} {said}"


FRAMEWORKS = {"soc2": ["CC6.6", "CC7.1", "CC7.2"], "pci": ["1.4.2", "10.4.1"], "cis_aws": ["2.2.3"]}
MITRE_ATTACK = ["T1098", "T1485"]
