# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Temporary SSH key pushed to a server.

What it notices, what to check, what it can't see and the events it reads: ec2_instance_connect.yml.
Exported from Owlwatch's detection library at v0.88.0, commit d1f9480."""

ID = "ec2_instance_connect"
EVENT_NAMES = ["SendSSHPublicKey", "SendSerialConsoleSSHPublicKey"]
DEFAULT_SEVERITY = "medium"


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES


def severity(record):
    return "high" if record.deepget("eventName") == "SendSerialConsoleSSHPublicKey" else DEFAULT_SEVERITY


def target(record):
    return record.deepget("requestParameters.instanceId")


def title(record):
    instance = target(record) or "?"
    if record.deepget("eventName") == "SendSerialConsoleSSHPublicKey":
        return f"SSH key pushed to the serial console of {instance} (EC2 Instance Connect)"
    user = record.deepget("requestParameters.instanceOSUser") or "?"
    return f"SSH key pushed to {instance} for operating-system user {user} (EC2 Instance Connect)"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1021.008", "T1021.004"]
