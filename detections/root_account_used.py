# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Root user used.

What it notices, what to check, what it can't see and the events it reads: root_account_used.yml.
Exported from Owlwatch's detection library at v0.88.0, commit d1f9480."""

ID = "root_account_used"
EVENT_NAMES = None
DEFAULT_SEVERITY = "high"
ALLOWLIST = False


def detect(record):
    if record.deepget("eventType") == "AwsServiceEvent":
        return False
    if record.deepget("userIdentity.invokedBy") is not None:
        return False
    if (record.deepget("eventName") == "CreateServiceLinkedRole"
            and record.deepget("requestParameters.aWSServiceName") == "organizations.amazonaws.com"
            and record.deepget("sourceIPAddress") == "AWS Internal"):
        return False
    return record.deepget("userIdentity.type") == "Root"


def title(record):
    acct = record.deepget("userIdentity.accountId", "unknown")
    return f"Root account used in {acct}: {record.deepget('eventName')}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["8.2.2", "10.4.1"], "cis_aws": ["1.3", "1.6", "4.3"]}
MITRE_ATTACK = ["T1078.004", "T1078.001"]
