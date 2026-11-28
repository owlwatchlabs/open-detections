# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Function opened to outside callers.

What it notices, what to check, what it can't see and the events it reads: lambda_public_invoke_granted.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "lambda_public_invoke_granted"
EVENT_NAMES = ["AddPermission20150331v2", "AddPermission20150331", "AddPermission"]
DEFAULT_SEVERITY = "high"


def detect(record):
    if record.deepget("eventName") not in EVENT_NAMES:
        return False
    principal = str(record.deepget("requestParameters.principal") or "")
    if principal == "*":
        return True
    if principal.endswith(".amazonaws.com"):
        return True
    if principal.isdigit():
        return True
    account, own = _arn_account(principal), _own_account(record)
    return bool(account) and bool(own) and account != own


def _arn_account(arn):
    parts = str(arn or "").split(":")
    if len(parts) > 5 and parts[0] == "arn" and parts[4].isdigit() and len(parts[4]) == 12:
        return parts[4]
    return None


def _own_account(record):
    return (_arn_account(record.deepget("requestParameters.functionName"))
            or str(record.deepget("recipientAccountId") or record.deepget("userIdentity.accountId") or ""))


def _scoped_to_own_account(record):
    own = str(record.deepget("recipientAccountId") or record.deepget("userIdentity.accountId") or "")
    source_account = str(record.deepget("requestParameters.sourceAccount") or "")
    arn_account = _arn_account(record.deepget("requestParameters.sourceArn"))
    checks = [a == own for a in (source_account, arn_account) if a]
    return bool(own) and bool(checks) and all(checks)


def severity(record):
    principal = str(record.deepget("requestParameters.principal") or "")
    if principal.endswith(".amazonaws.com") and _scoped_to_own_account(record):
        return "medium"
    if _function_url(record):
        return "medium"
    return DEFAULT_SEVERITY


def _function_url(record):
    action = str(record.deepget("requestParameters.action") or "")
    return action == "lambda:InvokeFunctionUrl" or str(record.deepget("requestParameters.functionUrlAuthType") or "").upper() == "NONE"


def target(record):
    return record.deepget("requestParameters.functionName")


def title(record):
    principal = record.deepget("requestParameters.principal") or "?"
    scope = ""
    if str(principal).endswith(".amazonaws.com"):
        source = record.deepget("requestParameters.sourceArn") or record.deepget("requestParameters.sourceAccount")
        scope = f" (limited to {source})" if source else " (no source restriction)"
    return f"Lambda invoke granted to '{principal}' on {target(record) or '(not said)'}{scope}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1546"]
