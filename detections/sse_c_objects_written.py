# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Objects encrypted with the writer's own key.

What it notices, what to check, what it can't see and the events it reads: sse_c_objects_written.yml.
Exported from Owlwatch's detection library at v0.85.0, commit 84e7945."""

ID = "sse_c_objects_written"
EVENT_NAMES = ["PutObject", "CopyObject", "CreateMultipartUpload", "UploadPart", "UploadPartCopy"]
DEFAULT_SEVERITY = "critical"
_SOURCE = "s3.amazonaws.com"
_SSE_C_HEADER = "x-amz-server-side-encryption-customer-algorithm"


def _sse_c(record):
    if str(record.deepget("additionalEventData.SSEApplied") or "") == "SSE_C":
        return True
    request = record.deepget("requestParameters")
    return isinstance(request, dict) and request.get(_SSE_C_HEADER) not in (None, "")


def detect(record):
    if record.deepget("eventName") not in EVENT_NAMES or record.deepget("eventSource") not in (None, _SOURCE):
        return False
    if record.deepget("eventType") == "AwsServiceEvent":
        return False
    return _sse_c(record)


def target(record):
    return record.deepget("requestParameters.bucketName") or record.deepget("recipientAccountId")


def title(record):
    bucket = record.deepget("requestParameters.bucketName") or "(not said)"
    key = record.deepget("requestParameters.key")
    said = f": {key}" if key else ""
    return f"Object in bucket {bucket} written with an encryption key the writer provides (SSE-C){said}"


FRAMEWORKS = {"soc2": ["A1.2", "CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1486"]
