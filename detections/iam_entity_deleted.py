# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""User or role deleted.

What it notices, what to check, what it can't see and the events it reads: iam_entity_deleted.yml.
Exported from Owlwatch's detection library at v0.89.0, commit 054b0f0."""

ID = "iam_entity_deleted"
EVENT_NAMES = ["DeleteUser", "DeleteRole"]
DEFAULT_SEVERITY = "high"


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES and record.deepget("eventSource", "iam.amazonaws.com") == "iam.amazonaws.com"


def target(record):
    return (record.deepget("requestParameters.userName")
            or record.deepget("requestParameters.roleName"))


def title(record):
    what = "user" if record.deepget("eventName") == "DeleteUser" else "role"
    return f"IAM {what} deleted: {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC6.2", "CC7.2"], "pci": ["8.2.4", "10.4.1"]}
MITRE_ATTACK = ["T1531"]
