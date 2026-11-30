# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""S3 Block Public Access loosened for the account.

What it notices, what to check, what it can't see and the events it reads: s3_account_public_access_block_loosened.yml.
Exported from Owlwatch's detection library at v0.85.0, commit 84e7945."""

ID = "s3_account_public_access_block_loosened"
EVENT_NAMES = ["PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock"]
DEFAULT_SEVERITY = "high"

SETTINGS_NAMES = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _on(value):
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def off_settings(record):
    config = record.deepget("requestParameters.PublicAccessBlockConfiguration")
    if not isinstance(config, dict):
        return None
    by_name = {str(k).lower(): v for k, v in config.items()}
    return [name for name in SETTINGS_NAMES if not _on(by_name.get(name.lower()))]


def detect(record):
    if record.deepget("eventSource", "s3.amazonaws.com") != "s3.amazonaws.com":
        return False
    name = record.deepget("eventName")
    if name == "DeleteAccountPublicAccessBlock":
        return True
    if name == "PutAccountPublicAccessBlock":
        off = off_settings(record)
        return off is None or bool(off)
    return False


def severity(record):
    return "critical" if record.deepget("eventName") == "DeleteAccountPublicAccessBlock" else "high"


def target(record):
    account = (record.deepget("requestParameters.x-amz-account-id") or record.deepget("recipientAccountId")
               or record.deepget("userIdentity.accountId"))
    return str(account) if account else None


def title(record):
    where = target(record) or "(not said)"
    if record.deepget("eventName") == "DeleteAccountPublicAccessBlock":
        return f"S3 Block Public Access removed for the whole account {where}"
    off = off_settings(record)
    what = "settings not in the record" if off is None else ", ".join(off) + " off"
    return f"S3 Block Public Access loosened for the whole account {where}: {what}"


FRAMEWORKS = {"soc2": ["CC7.1", "CC7.2"], "pci": ["10.4.1"], "cis_aws": ["2.1.4", "4.8"]}
MITRE_ATTACK = ["T1685", "T1530"]
