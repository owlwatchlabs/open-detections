# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Account's contacts changed or account closed.

What it notices, what to check, what it can't see and the events it reads: account_contact_changed.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "account_contact_changed"
EVENT_NAMES = ["StartPrimaryEmailUpdate", "AcceptPrimaryEmailUpdate", "PutAlternateContact", "DeleteAlternateContact",
               "PutContactInformation", "CloseAccount"]
DEFAULT_SEVERITY = "high"
_ACCOUNT_SOURCE = "account.amazonaws.com"
_ROOT_EMAIL = {"StartPrimaryEmailUpdate", "AcceptPrimaryEmailUpdate"}


def _rp(record, *keys):
    for key in keys:
        value = record.deepget(f"requestParameters.{key}")
        if value not in (None, ""):
            return str(value)
    return ""


def _contact_type(record):
    return _rp(record, "alternateContactType", "AlternateContactType").upper()


def detect(record):
    name, source = record.deepget("eventName"), record.deepget("eventSource")
    if name == "CloseAccount":
        return source in (None, "organizations.amazonaws.com", _ACCOUNT_SOURCE)
    return name in EVENT_NAMES and source in (None, _ACCOUNT_SOURCE)


def severity(record):
    name = record.deepget("eventName")
    if name in _ROOT_EMAIL or name == "CloseAccount":
        return "critical"
    if name in ("PutAlternateContact", "DeleteAlternateContact"):
        return "high" if _contact_type(record) == "SECURITY" else "medium"
    return "medium"


def target(record):
    return (_rp(record, "accountId", "AccountId")
            or str(record.deepget("recipientAccountId") or record.deepget("userIdentity.accountId") or "") or None)


def title(record):
    name, account = record.deepget("eventName"), target(record) or "(not said)"
    if name == "StartPrimaryEmailUpdate":
        return f"Root user's email change started for account {account}"
    if name == "AcceptPrimaryEmailUpdate":
        return f"Root user's email changed for account {account}"
    if name == "CloseAccount":
        return f"Account {account} closed"
    if name in ("PutAlternateContact", "DeleteAlternateContact"):
        kind = _contact_type(record).lower() or "an alternate"
        return f"Account {account}'s {kind} contact {'set' if name.startswith('Put') else 'removed'}"
    return f"Account {account}'s contact information changed"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"], "cis_aws": ["1.1", "1.2"]}
MITRE_ATTACK = ["T1098", "T1531"]
