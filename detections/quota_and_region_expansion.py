# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Region turned on or quota raised.

What it notices, what to check, what it can't see and the events it reads: quota_and_region_expansion.yml.
Exported from Owlwatch's detection library at v0.85.0, commit 84e7945."""

ID = "quota_and_region_expansion"
EVENT_NAMES = ["EnableRegion", "RequestServiceQuotaIncrease"]
DEFAULT_SEVERITY = "medium"
_ACCOUNT = "account.amazonaws.com"
_QUOTAS = "servicequotas.amazonaws.com"

_ACCELERATOR = {
    "L-DB2E81BA": "G and VT", "L-3819A6DF": "G and VT Spot",
    "L-417A185B": "P", "L-7212CCBC": "P Spot",
    "L-74FC7D96": "F", "L-88CF9481": "F Spot",
    "L-1945791B": "Inf", "L-B5D1601B": "Inf Spot",
    "L-2C3B7624": "Trn", "L-6B0D517C": "Trn Spot",
    "L-6E869C2A": "DL", "L-85EED4F7": "DL Spot",
}
_INSTANCES = {
    "L-1216C47A": "Standard", "L-34B43A08": "Standard Spot",
    "L-43DA4232": "High Memory", "L-F7808C92": "HPC",
    "L-7295265B": "X", "L-E3A00192": "X Spot",
}


def _rp(record, *keys):
    for key in keys:
        for name in (key, key[:1].lower() + key[1:]):
            value = record.deepget(f"requestParameters.{name}")
            if value not in (None, ""):
                return str(value)
    return ""


def detect(record):
    name, source = record.deepget("eventName"), record.deepget("eventSource")
    if name == "EnableRegion":
        return source in (None, _ACCOUNT)
    return name == "RequestServiceQuotaIncrease" and source in (None, _QUOTAS)


def _quota(record):
    service, code = _rp(record, "ServiceCode").lower(), _rp(record, "QuotaCode").upper()
    if service != "ec2":
        return service, code, ""
    return service, code, _ACCELERATOR.get(code) or _INSTANCES.get(code, "")


def severity(record):
    if record.deepget("eventName") == "EnableRegion":
        return "high"
    service, code, _ = _quota(record)
    if service == "ec2" and code in _ACCELERATOR:
        return "high"
    if service == "ec2" and code in _INSTANCES:
        return "medium"
    return "low"


def target(record):
    if record.deepget("eventName") == "EnableRegion":
        return (_rp(record, "AccountId") or str(record.deepget("recipientAccountId") or "")
                or str(record.deepget("userIdentity.accountId") or "") or None)
    return record.deepget("recipientAccountId") or record.deepget("userIdentity.accountId")


def title(record):
    if record.deepget("eventName") == "EnableRegion":
        return f"Region {_rp(record, 'RegionName') or '(not said)'} turned on for account {target(record) or '(not said)'}"
    service, code, what = _quota(record)
    region = record.deepget("awsRegion") or "(not said)"
    wanted = _rp(record, "DesiredValue")
    wanted = wanted[:-2] if wanted.endswith(".0") else wanted
    to = f" to {wanted}" if wanted else ""
    if what:
        return f"EC2 quota for {what} instances raised{to} in {region}"
    return f"Quota {code or '(not said)'} of {service or '(not said)'} raised{to} in {region}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1535", "T1496", "T1578.005"]
