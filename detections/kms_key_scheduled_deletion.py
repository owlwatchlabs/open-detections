# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Encryption key disabled or scheduled for deletion.

What it notices, what to check, what it can't see and the events it reads: kms_key_scheduled_deletion.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "kms_key_scheduled_deletion"
EVENT_NAMES = ["ScheduleKeyDeletion", "DisableKey"]
DEFAULT_SEVERITY = "high"


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES


def severity(record):
    return "critical" if record.deepget("eventName") == "ScheduleKeyDeletion" else "high"


def title(record):
    key = record.deepget("requestParameters.keyId", "a KMS key")
    return f"KMS key at risk: {record.deepget('eventName')} on {key}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["3.5.1", "3.6.1", "10.4.1"], "cis_aws": ["4.7"]}
MITRE_ATTACK = ["T1485"]
