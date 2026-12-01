# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Organization service cut off.

What it notices, what to check, what it can't see and the events it reads: organization_services_cut_off.yml.
Exported from Owlwatch's detection library at v0.88.0, commit d1f9480."""

ID = "organization_services_cut_off"
_SOURCE = "organizations.amazonaws.com"
_SAID = {"DisableAWSServiceAccess": "cut off from the organization",
         "DeregisterDelegatedAdministrator": "delegated administrator removed"}
EVENT_NAMES = sorted(_SAID)
DEFAULT_SEVERITY = "critical"
_NOT_SAID = "(not said)"


def detect(record):
    return record.deepget("eventName") in _SAID and record.deepget("eventSource") == _SOURCE


def _text(record, path):
    value = record.deepget(path)
    return value[:200] if isinstance(value, str) and value else ""


def _service(record):
    return _text(record, "requestParameters.servicePrincipal")


def _account(record):
    return _text(record, "requestParameters.accountId")


def target(record):
    return _service(record) or None


def title(record):
    name = record.deepget("eventName")
    service = _service(record) or _NOT_SAID
    if name == "DeregisterDelegatedAdministrator":
        return f"Organization service's delegated administrator removed: {service} (account {_account(record) or _NOT_SAID})"
    return f"Organization service cut off from the organization: {service}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"], "cis_aws": ["4.15"]}
MITRE_ATTACK = ["T1685", "T1666"]
