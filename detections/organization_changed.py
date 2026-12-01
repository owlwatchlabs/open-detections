# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Organization changed.

What it notices, what to check, what it can't see and the events it reads: organization_changed.yml.
Exported from Owlwatch's detection library at v0.89.0, commit 054b0f0."""

ID = "organization_changed"
EVENT_NAMES = [
    "LeaveOrganization", "CreateAccount", "InviteAccountToOrganization",
    "RemoveAccountFromOrganization", "DeletePolicy", "DetachPolicy",
    "DisablePolicyType",
    "UpdatePolicy",
]
_ACCESS_POLICIES = {"SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"}
DEFAULT_SEVERITY = "critical"


def detect(record):
    if record.deepget("eventSource", "organizations.amazonaws.com") != "organizations.amazonaws.com":
        return False
    return record.deepget("eventName") in EVENT_NAMES


def severity(record):
    if record.deepget("eventName") == "UpdatePolicy":
        kind = record.deepget("responseElements.policy.policySummary.type")
        return "critical" if kind in _ACCESS_POLICIES or not kind else "high"
    return "critical"


def title(record):
    if record.deepget("eventName") == "UpdatePolicy":
        name = (record.deepget("responseElements.policy.policySummary.name") or record.deepget("requestParameters.name")
                or record.deepget("requestParameters.policyId") or "a policy")
        return f"AWS Organization change: organization policy edited: {name}"
    return f"AWS Organization change: {record.deepget('eventName')}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"], "cis_aws": ["4.15"]}
MITRE_ATTACK = ["T1666"]
