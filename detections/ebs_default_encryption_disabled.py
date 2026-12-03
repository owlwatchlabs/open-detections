# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Disk encryption by default turned off.

What it notices, what to check, what it can't see and the events it reads: ebs_default_encryption_disabled.yml.
Exported from Owlwatch's detection library at v0.90.0, commit adb4fc6."""

ID = "ebs_default_encryption_disabled"
EVENT_NAMES = ["DisableEbsEncryptionByDefault", "ModifyEbsDefaultKmsKeyId"]
DEFAULT_SEVERITY = "medium"


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES


def target(record):
    return f"{record.deepget('recipientAccountId') or record.deepget('userIdentity.accountId') or '?'} ({record.deepget('awsRegion') or '?'})"


def title(record):
    if record.deepget("eventName") == "ModifyEbsDefaultKmsKeyId":
        return f"Default disk encryption key changed in {target(record)}: check the key is yours"
    return f"Disk encryption by default turned off in {target(record)}"


FRAMEWORKS = {"soc2": ["CC7.1", "CC7.2"], "pci": ["3.5.1", "10.4.1"], "cis_aws": ["5.1.1"]}
MITRE_ATTACK = ["T1578"]
