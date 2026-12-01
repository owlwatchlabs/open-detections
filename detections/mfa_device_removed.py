# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""MFA device removed.

What it notices, what to check, what it can't see and the events it reads: mfa_device_removed.yml.
Exported from Owlwatch's detection library at v0.89.0, commit 054b0f0."""

ID = "mfa_device_removed"
EVENT_NAMES = ["DeactivateMFADevice"]
DEFAULT_SEVERITY = "high"


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES


def _root(record):
    serial = str(record.deepget("requestParameters.serialNumber") or "")
    return serial.endswith(":mfa/root-account-mfa-device") or (
        record.deepget("userIdentity.type") == "Root" and not record.deepget("requestParameters.userName"))


def severity(record):
    return "critical" if _root(record) else "high"


def target(record):
    if _root(record):
        return "the root user"
    return record.deepget("requestParameters.userName") or str(record.deepget("requestParameters.serialNumber") or "").rsplit("/", 1)[-1] or None


def title(record):
    return f"MFA device turned off for {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["8.4.1", "8.4.2", "10.4.1"], "cis_aws": ["1.4", "1.5", "1.9"]}
MITRE_ATTACK = ["T1556.006"]
