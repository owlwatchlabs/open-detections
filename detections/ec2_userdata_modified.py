# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Startup script changed on a server.

What it notices, what to check, what it can't see and the events it reads: ec2_userdata_modified.yml.
Exported from Owlwatch's detection library at v0.88.0, commit d1f9480."""

ID = "ec2_userdata_modified"
EVENT_NAMES = ["ModifyInstanceAttribute"]
DEFAULT_SEVERITY = "high"


def detect(record):
    if record.deepget("eventName") != "ModifyInstanceAttribute":
        return False
    rp = record.deepget("requestParameters") or {}
    return bool(rp.get("userData") or rp.get("attribute") == "userData")


def target(record):
    return record.deepget("requestParameters.instanceId")


def title(record):
    return f"EC2 userData modified (boot-script injection): {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC7.2", "CC8.1"], "pci": ["6.5.1", "10.4.1"]}
MITRE_ATTACK = ["T1059", "T1546"]
