# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""New long-lived credentials.

What it notices, what to check, what it can't see and the events it reads: additional_credentials_created.yml.
Exported from Owlwatch's detection library at v0.84.0, commit 2f0bfba."""

ID = "additional_credentials_created"
EVENT_NAMES = [
    "CreateAccessKey", "CreateKeyPair", "ImportKeyPair",
]
DEFAULT_SEVERITY = "high"


_SOURCE = {"CreateAccessKey": "iam.amazonaws.com", "CreateKeyPair": "ec2.amazonaws.com", "ImportKeyPair": "ec2.amazonaws.com"}


def detect(record):
    name = record.deepget("eventName")
    source = _SOURCE.get(name)
    return name in EVENT_NAMES and record.deepget("eventSource", source) == source


def target(record):
    return (record.deepget("responseElements.accessKey.userName")
            or record.deepget("requestParameters.userName")
            or record.deepget("requestParameters.keyName"))


def title(record):
    return f"New credential created ({record.deepget('eventName')}) for {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC6.2", "CC7.2"], "pci": ["8.2.4", "10.4.1"], "cis_aws": ["1.10"]}
MITRE_ATTACK = ["T1098.001"]
