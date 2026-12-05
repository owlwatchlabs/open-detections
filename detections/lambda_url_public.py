# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Lambda function reachable from the internet.

What it notices, what to check, what it can't see and the events it reads: lambda_url_public.yml.
Exported from Owlwatch's detection library at v0.91.0, commit cc1629c."""

ID = "lambda_url_public"
EVENT_NAMES = ["CreateFunctionUrlConfig", "CreateFunctionUrlConfig20211031",
               "UpdateFunctionUrlConfig", "UpdateFunctionUrlConfig20211031"]
DEFAULT_SEVERITY = "medium"


def detect(record):
    if record.deepget("eventName") not in EVENT_NAMES:
        return False
    return str(record.deepget("requestParameters.authType") or "").upper() == "NONE"


def target(record):
    return record.deepget("requestParameters.functionName")


def title(record):
    return f"Lambda function reachable from the internet without sign-in: {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC6.6", "CC7.1", "CC7.2"], "pci": ["1.4.2", "10.4.1"]}
MITRE_ATTACK = ["T1190"]
