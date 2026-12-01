# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""GuardDuty or Config turned off.

What it notices, what to check, what it can't see and the events it reads: guardduty_or_config_disabled.yml.
Exported from Owlwatch's detection library at v0.89.0, commit 054b0f0."""

ID = "guardduty_or_config_disabled"
EVENT_NAMES = [
    "DeleteDetector", "DisableOrganizationAdminAccount", "UpdateDetector",
    "StopConfigurationRecorder", "DeleteConfigurationRecorder",
    "DeleteDeliveryChannel",   "DeleteMembers", "StopMonitoringMembers",
]
DEFAULT_SEVERITY = "critical"


_SOURCES = ("guardduty.amazonaws.com", "config.amazonaws.com")


def detect(record):
    if record.deepget("eventSource", _SOURCES[0]) not in _SOURCES:
        return False
    name = record.deepget("eventName")
    if name == "UpdateDetector":
        return record.deepget("requestParameters.enable") is False
    return name in EVENT_NAMES


def title(record):
    return f"Detective control disabled: {record.deepget('eventName')}"


FRAMEWORKS = {"soc2": ["CC7.1", "CC7.2"], "pci": ["10.4.1", "10.7.1", "10.7.2"], "cis_aws": ["3.3", "4.9"]}
MITRE_ATTACK = ["T1685", "T1685.002"]
