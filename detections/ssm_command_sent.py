# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Command sent to a server.

What it notices, what to check, what it can't see and the events it reads: ssm_command_sent.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "ssm_command_sent"
EVENT_NAMES = ["SendCommand"]
DEFAULT_SEVERITY = "high"


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES


def target(record):
    ids = record.deepget("requestParameters.instanceIds")
    if isinstance(ids, list) and ids:
        return ids[0]
    return record.deepget("requestParameters.documentName")


def title(record):
    doc = record.deepget("requestParameters.documentName") or "?"
    return f"SSM command sent to EC2 (document: {doc})"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1651"]
