# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""New access key.

What it notices, what to check, what it can't see and the events it reads: access_key_created.yml.
Exported from Owlwatch's detection library at v0.86.0, commit 8b6ab4e."""

ID = "access_key_created"
EVENT_NAMES = ["CreateAccessKey"]
DEFAULT_SEVERITY = "high"


def detect(record):
    if record.deepget("eventName") != "CreateAccessKey":
        return False
    return record.deepget("responseElements.accessKey") is not None


def title(record):
    target = (record.deepget("responseElements.accessKey.userName")
              or record.deepget("requestParameters.userName", "a user"))
    return f"Access key created for {target}"


FRAMEWORKS = {"soc2": ["CC6.2", "CC7.2"], "pci": ["8.2.4", "8.6.1", "8.6.2", "8.6.3", "10.4.1"], "cis_aws": ["1.3", "1.10"]}
MITRE_ATTACK = ["T1098.001"]
