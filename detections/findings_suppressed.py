# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Security findings hidden.

What it notices, what to check, what it can't see and the events it reads: findings_suppressed.yml.
Exported from Owlwatch's detection library at v0.91.0, commit cc1629c."""

ID = "findings_suppressed"
EVENT_NAMES = ["CreateFilter", "UpdateFilter", "ArchiveFindings", "CreateAutomationRule",
               "BatchUpdateAutomationRules", "BatchUpdateFindings"]
DEFAULT_SEVERITY = "high"
_GUARDDUTY, _HUB = "guardduty.amazonaws.com", "securityhub.amazonaws.com"


def _suppresses(actions):
    for action in actions if isinstance(actions, list) else []:
        if not isinstance(action, dict):
            continue
        update = action.get("findingFieldsUpdate") or action.get("FindingFieldsUpdate") or {}
        workflow = update.get("workflow") or update.get("Workflow") or {}
        if str(workflow.get("status") or workflow.get("Status") or "").upper() == "SUPPRESSED":
            return True
    return False


def _what(record):
    source, name = record.deepget("eventSource"), record.deepget("eventName")
    if source in (None, _GUARDDUTY) and name in ("CreateFilter", "UpdateFilter"):
        if str(record.deepget("requestParameters.action") or "").upper() == "ARCHIVE":
            return ("GuardDuty filter archives findings", "high")
        return None
    if source in (None, _GUARDDUTY) and name == "ArchiveFindings":
        ids = record.deepget("requestParameters.findingIds")
        return (f"{len(ids) if isinstance(ids, list) else 'some'} GuardDuty finding(s) archived", "medium")
    if source in (None, _HUB) and name == "CreateAutomationRule":
        return ("Security Hub rule suppresses findings", "high") if _suppresses(record.deepget("requestParameters.actions")) else None
    if source in (None, _HUB) and name == "BatchUpdateAutomationRules":
        items = record.deepget("requestParameters.updateAutomationRulesRequestItems") or []
        if isinstance(items, list) and any(isinstance(i, dict) and _suppresses(i.get("actions")) for i in items):
            return ("Security Hub rule changed to suppress findings", "high")
        return None
    if source in (None, _HUB) and name == "BatchUpdateFindings":
        if record.deepget("userIdentity.invokedBy") == _HUB:
            return None
        if str(record.deepget("requestParameters.workflow.status") or "").upper() == "SUPPRESSED":
            ids = record.deepget("requestParameters.findingIdentifiers")
            return (f"{len(ids) if isinstance(ids, list) else 'some'} Security Hub finding(s) suppressed", "medium")
    return None


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES and _what(record) is not None


def severity(record):
    what = _what(record)
    return what[1] if what else DEFAULT_SEVERITY


def target(record):
    return (record.deepget("requestParameters.name") or record.deepget("requestParameters.filterName")
            or record.deepget("requestParameters.ruleName") or record.deepget("requestParameters.detectorId")
            or record.deepget("responseElements.ruleArn"))


def title(record):
    what = _what(record)
    named = target(record)
    return f"{what[0] if what else 'Findings hidden'}" + (f": {named}" if named else "")


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1", "10.7.1", "10.7.2"]}
MITRE_ATTACK = ["T1685"]
