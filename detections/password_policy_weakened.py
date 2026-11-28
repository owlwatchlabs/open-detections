# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Weak password policy.

What it notices, what to check, what it can't see and the events it reads: password_policy_weakened.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "password_policy_weakened"
EVENT_NAMES = ["UpdateAccountPasswordPolicy", "DeleteAccountPasswordPolicy"]
DEFAULT_SEVERITY = "medium"

MIN_LENGTH, MIN_REUSE = 14, 24
_REQUIRED = ("requireSymbols", "requireNumbers", "requireUppercaseCharacters", "requireLowercaseCharacters")


def weaknesses(record):
    rp = record.deepget("requestParameters") or {}
    said = []
    try:
        if int(rp.get("minimumPasswordLength") or 6) < MIN_LENGTH:
            said.append(f"shorter than {MIN_LENGTH} characters allowed")
    except (TypeError, ValueError):
        pass
    try:
        if int(rp.get("passwordReusePrevention") or 0) < MIN_REUSE:
            said.append(f"reuse of the last {MIN_REUSE} allowed")
    except (TypeError, ValueError):
        pass
    missing = [k for k in _REQUIRED if rp.get(k) is not True and str(rp.get(k)).lower() != "true"]
    if missing:
        said.append("not every kind of character required")
    return said


def detect(record):
    name = record.deepget("eventName")
    if name == "DeleteAccountPasswordPolicy":
        return True
    return name == "UpdateAccountPasswordPolicy" and bool(weaknesses(record))


def severity(record):
    return "high" if record.deepget("eventName") == "DeleteAccountPasswordPolicy" else "medium"


def target(record):
    return record.deepget("recipientAccountId") or record.deepget("userIdentity.accountId")


def title(record):
    if record.deepget("eventName") == "DeleteAccountPasswordPolicy":
        return f"Password policy deleted in {target(record) or '(not said)'}"
    return f"Weak password policy set in {target(record) or '(not said)'}: {'; '.join(weaknesses(record))}"


FRAMEWORKS = {"soc2": ["CC7.1", "CC7.2"], "pci": ["8.3.6", "10.4.1"], "cis_aws": ["1.7", "1.8"]}
MITRE_ATTACK = ["T1556"]
