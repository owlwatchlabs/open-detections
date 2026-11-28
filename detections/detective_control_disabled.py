# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Alarm, flow log or Config rule deleted.

What it notices, what to check, what it can't see and the events it reads: detective_control_disabled.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "detective_control_disabled"
EVENT_NAMES = [
    "DeleteAlarms", "DisableAlarmActions",
    "DeleteFlowLogs",
    "DeleteConfigRule", "DeleteConfigurationAggregator",
    "DeleteInsightRules",
]
DEFAULT_SEVERITY = "high"


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES


def target(record):
    rp = record.deepget("requestParameters") or {}
    for k in ("alarmNames", "flowLogIds", "configRuleName",
              "configurationAggregatorName", "ruleNames"):
        v = rp.get(k)
        if isinstance(v, list) and v:
            return v[0]
        if v:
            return v
    return None


def title(record):
    return f"Detective control disabled: {record.deepget('eventName')}"


FRAMEWORKS = {"soc2": ["CC7.1", "CC7.2"], "pci": ["10.4.1", "10.7.1", "10.7.2"], "cis_aws": ["3.7", "4.9"]}
MITRE_ATTACK = ["T1685"]
