# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Security service turned off.

What it notices, what to check, what it can't see and the events it reads: security_service_disabled.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "security_service_disabled"
EVENT_NAMES = ["DisableSecurityHub", "DisableSecurityHubV2", "BatchDisableStandards", "DisableImportFindingsForProduct", "DisableMacie",
               "UpdateMacieSession", "Disable", "DisableDelegatedAdminAccount", "DeleteAnalyzer", "DeleteGraph"]
DEFAULT_SEVERITY = "high"
_INSPECTOR_TYPES = {"EC2", "ECR", "LAMBDA", "LAMBDA_CODE", "CODE_REPOSITORY"}

_WHAT = {
    ("securityhub.amazonaws.com", "DisableSecurityHub"): ("Security Hub turned off", "critical"),
    ("securityhub.amazonaws.com", "DisableSecurityHubV2"): ("Security Hub turned off", "critical"),
    ("securityhub.amazonaws.com", "BatchDisableStandards"): ("Security Hub standards turned off", "high"),
    ("securityhub.amazonaws.com", "DisableImportFindingsForProduct"): ("A product's findings no longer sent to Security Hub", "high"),
    ("macie2.amazonaws.com", "UpdateMacieSession"): ("Macie paused", "high"),
    ("inspector2.amazonaws.com", "DisableDelegatedAdminAccount"): ("Inspector's delegated administrator removed", "high"),
    ("macie2.amazonaws.com", "DisableMacie"): ("Macie turned off", "high"),
    ("inspector2.amazonaws.com", "Disable"): ("Inspector turned off", "critical"),
    ("access-analyzer.amazonaws.com", "DeleteAnalyzer"): ("IAM Access Analyzer deleted", "high"),
    ("detective.amazonaws.com", "DeleteGraph"): ("Detective's behavior graph deleted", "high"),
}


def _which(record):
    return _WHAT.get((record.deepget("eventSource"), record.deepget("eventName")))


def _inspector_types(record):
    named = record.deepget("requestParameters.resourceTypes") or []
    return {str(t).upper() for t in named} if isinstance(named, list) else set()


def detect(record):
    if _which(record) is None:
        return False
    if record.deepget("eventName") == "UpdateMacieSession":
        return str(record.deepget("requestParameters.status") or "").upper() == "PAUSED"
    return True


def severity(record):
    which = _which(record)
    if which and record.deepget("eventName") == "Disable":
        named = _inspector_types(record)
        return "critical" if not named or named >= _INSPECTOR_TYPES else "high"
    return which[1] if which else DEFAULT_SEVERITY


def target(record):
    accounts = record.deepget("requestParameters.accountIds")
    if isinstance(accounts, list) and accounts:
        return ", ".join(str(a) for a in accounts[:10]) + (f" and {len(accounts) - 10} more" if len(accounts) > 10 else "")
    return (record.deepget("requestParameters.analyzerName") or record.deepget("requestParameters.graphArn")
            or f"{record.deepget('recipientAccountId') or record.deepget('userIdentity.accountId') or '?'} ({record.deepget('awsRegion') or '?'})")


def title(record):
    which = _which(record)
    said = which[0] if which else "A security service turned off"
    if which and record.deepget("eventName") == "Disable" and severity(record) == "high":
        said = f"Inspector's {', '.join(sorted(_inspector_types(record)))} scanning turned off"
    return f"{said}: {target(record)}"


FRAMEWORKS = {"soc2": ["CC7.1", "CC7.2"], "pci": ["10.4.1", "10.7.1", "10.7.2"], "cis_aws": ["1.19", "2.1.3", "4.16"]}
MITRE_ATTACK = ["T1685"]
