# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Bucket made public.

What it notices, what to check, what it can't see and the events it reads: s3_bucket_made_public.yml.
Exported from Owlwatch's detection library at v0.79.0, commit 3b21ee9."""

ID = "s3_bucket_made_public"
EVENT_NAMES = ["PutBucketAcl", "PutBucketPolicy",
               "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"]
DEFAULT_SEVERITY = "high"

_PUBLIC_CANNED = {"public-read", "public-read-write", "authenticated-read"}
_PUBLIC_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _policy_is_public(raw):
    import json
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            flat = raw.replace(" ", "")
            return '"Principal":"*"' in flat or '"AWS":"*"' in flat
    if not isinstance(raw, dict):
        return False
    stmts = raw.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for s in stmts:
        if not isinstance(s, dict) or s.get("Effect") != "Allow":
            continue
        p = s.get("Principal")
        if p == "*":
            return True
        if isinstance(p, dict):
            aws = p.get("AWS")
            if aws == "*" or (isinstance(aws, list) and "*" in aws):
                return True
    return False


def detect(record):
    name = record.deepget("eventName")

    if name == "DeleteBucketPublicAccessBlock":
        return True

    if name == "PutBucketPublicAccessBlock":
        cfg = record.deepget("requestParameters.PublicAccessBlockConfiguration") or {}
        return any(v is False for v in cfg.values())

    if name == "PutBucketAcl":
        canned = record.deepget("requestParameters.x-amz-acl")
        canned = canned if isinstance(canned, list) else [canned]
        if any(str(c or "").lower() in _PUBLIC_CANNED for c in canned):
            return True
        grants = record.deepget("requestParameters.AccessControlPolicy.AccessControlList.Grant") or []
        grants = grants if isinstance(grants, list) else [grants]
        for g in grants:
            uri = (g.get("Grantee") or {}).get("URI") if isinstance(g, dict) else None
            if uri in _PUBLIC_URIS:
                return True
        return False

    if name == "PutBucketPolicy":
        return _policy_is_public(record.deepget("requestParameters.bucketPolicy"))

    return False


def title(record):
    b = record.deepget("requestParameters.bucketName", "an S3 bucket")
    return f"S3 exposure risk on {b}: {record.deepget('eventName')}"


FRAMEWORKS = {"soc2": ["CC6.6", "CC7.1", "CC7.2"], "pci": ["1.4.2", "10.4.1"], "cis_aws": ["2.1.4", "4.8"]}
MITRE_ATTACK = ["T1530"]
