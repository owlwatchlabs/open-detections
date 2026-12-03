# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Domain transfer unlocked.

What it notices, what to check, what it can't see and the events it reads: domain_transfer_unlocked.yml.
Exported from Owlwatch's detection library at v0.90.0, commit adb4fc6."""

ID = "domain_transfer_unlocked"
EVENT_NAMES = ["DisableDomainTransferLock", "disableDomainTransferLock", "TransferDomainToAnotherAwsAccount",
               "transferDomainToAnotherAwsAccount", "RetrieveDomainAuthCode", "retrieveDomainAuthCode"]
DEFAULT_SEVERITY = "high"
_WHAT = {"disabledomaintransferlock": "transfer lock turned off", "retrievedomainauthcode": "transfer code read",
         "transferdomaintoanotherawsaccount": "offered to another AWS account"}


def _name(record):
    return str(record.deepget("eventName") or "").lower()


def detect(record):
    return record.deepget("eventSource") == "route53domains.amazonaws.com" and _name(record) in _WHAT


def severity(record):
    return "critical" if _name(record) == "transferdomaintoanotherawsaccount" else "high"


def target(record):
    domain = record.deepget("requestParameters.domainName")
    return domain.get("name") if isinstance(domain, dict) else domain


def title(record):
    return f"Domain {_WHAT.get(_name(record), 'changed')}: {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1584.001"]
