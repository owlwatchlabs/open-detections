# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Cost alerts removed.

What it notices, what to check, what it can't see and the events it reads: cost_alerting_disabled.yml.
Exported from Owlwatch's detection library at v0.90.0, commit adb4fc6."""

ID = "cost_alerting_disabled"
EVENT_NAMES = ["DeleteBudget", "DeleteNotification", "DeleteSubscriber", "DeleteAnomalyMonitor",
               "DeleteAnomalySubscription"]
DEFAULT_SEVERITY = "medium"
_SAID = {
    ("budgets.amazonaws.com", "DeleteBudget"): "Budget deleted",
    ("budgets.amazonaws.com", "DeleteNotification"): "Budget alert removed",
    ("budgets.amazonaws.com", "DeleteSubscriber"): "Budget alert's recipient removed",
    ("ce.amazonaws.com", "DeleteAnomalyMonitor"): "Cost anomaly monitor deleted",
    ("ce.amazonaws.com", "DeleteAnomalySubscription"): "Cost anomaly alert deleted",
}


def _said(record):
    return _SAID.get((record.deepget("eventSource"), record.deepget("eventName")))


def detect(record):
    return _said(record) is not None


def target(record):
    for field in ("BudgetName", "budgetName", "MonitorArn", "monitorArn", "SubscriptionArn", "subscriptionArn"):
        value = record.deepget(f"requestParameters.{field}")
        if value:
            return value
    return None


def title(record):
    named = target(record)
    return f"{_said(record) or 'Cost alerting removed'}" + (f": {str(named).split('/')[-1]}" if named else "")


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1685", "T1496"]
