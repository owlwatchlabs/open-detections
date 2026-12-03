# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Data set to copy to another account.

What it notices, what to check, what it can't see and the events it reads: data_replicated_out.yml.
Exported from Owlwatch's detection library at v0.90.0, commit adb4fc6."""

ID = "data_replicated_out"
EVENT_NAMES = ["PutBucketReplication", "AuthorizeSnapshotAccess", "ExportTableToPointInTime"]
DEFAULT_SEVERITY = "high"
_SKIPPED_SERVICES = {"cloudformation.amazonaws.com"}


def _as_list(value):
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return [value] if isinstance(value, dict) else []


def _own(record):
    return str(record.deepget("recipientAccountId") or record.deepget("userIdentity.accountId") or "")


def _rules(record):
    config = record.deepget("requestParameters.ReplicationConfiguration")
    if not isinstance(config, dict):
        return []
    return _as_list(config.get("Rule")) or _as_list(config.get("Rules"))


def _destinations(record):
    out = []
    for rule in _rules(record):
        if str(rule.get("Status") or "Enabled").lower() != "enabled":
            continue
        dest = rule.get("Destination") if isinstance(rule.get("Destination"), dict) else {}
        bucket = str(dest.get("Bucket") or "").replace("arn:aws:s3:::", "")
        out.append((bucket, str(dest.get("Account") or "")))
    return out


def _what(record):
    name, own = record.deepget("eventName"), _own(record)
    if name == "PutBucketReplication":
        dests = _destinations(record)
        if not dests:
            return None
        outside = [(b, a) for b, a in dests if a and a != own]
        if outside:
            return (f"replicated to bucket {outside[0][0] or '(not said)'}", outside[0][1], "high")
        if all(a == own for _, a in dests):
            return None
        return (f"replicated to bucket {dests[0][0] or '(not said)'} (its account not said)", "", "medium")
    if name == "AuthorizeSnapshotAccess":
        account = str(record.deepget("requestParameters.accountWithRestoreAccess") or "")
        return ("Redshift snapshot shared", account, "high") if account and account != own else None
    if name == "ExportTableToPointInTime":
        owner = str(record.deepget("requestParameters.s3BucketOwner") or "")
        if not owner or owner == own:
            return None
        return (f"DynamoDB table exported to bucket {record.deepget('requestParameters.s3Bucket') or '(not said)'}", owner, "high")
    return None


def detect(record):
    if record.deepget("eventName") not in EVENT_NAMES:
        return False
    if record.deepget("userIdentity.invokedBy") in _SKIPPED_SERVICES:
        return False
    return _what(record) is not None


def severity(record):
    what = _what(record)
    return what[2] if what else DEFAULT_SEVERITY


def target(record):
    return (record.deepget("requestParameters.bucketName") or record.deepget("requestParameters.snapshotIdentifier")
            or record.deepget("requestParameters.snapshotArn") or record.deepget("requestParameters.tableArn"))


def title(record):
    what = _what(record)
    if not what:
        return f"Data set to be copied out: {target(record) or '(not said)'}"
    said, account, _ = what
    to = f" in account {account}" if account else ""
    if record.deepget("eventName") == "PutBucketReplication":
        return f"S3 bucket {target(record) or '(not said)'} {said}{to}"
    if record.deepget("eventName") == "AuthorizeSnapshotAccess":
        return f"{said} with account {account}: {target(record) or '(not said)'}"
    return f"{said}{to}: {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC6.7", "CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1537"]
