# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Address added to GuardDuty's trusted list.

What it notices, what to check, what it can't see and the events it reads: guardduty_ip_whitelisted.yml.
Exported from Owlwatch's detection library at v0.81.0, commit f1fa2cc."""

ID = "guardduty_ip_whitelisted"
EVENT_NAMES = ["CreateIPSet", "UpdateIPSet", "CreateThreatIntelSet", "UpdateThreatIntelSet"]
DEFAULT_SEVERITY = "critical"


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES


def target(record):
    return (record.deepget("requestParameters.name")
            or record.deepget("requestParameters.detectorId"))


def title(record):
    return f"GuardDuty trusted-IP/threat set changed ({record.deepget('eventName')})"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1", "10.7.1", "10.7.2"]}
MITRE_ATTACK = ["T1685"]
