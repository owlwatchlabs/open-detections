# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Instances with accelerators launched.

What it notices, what to check, what it can't see and the events it reads: gpu_instances_launched.yml.
Exported from Owlwatch's detection library at v0.90.0, commit adb4fc6."""

import re

ID = "gpu_instances_launched"
EVENT_NAMES = ["RunInstances", "CreateLaunchTemplate", "CreateLaunchTemplateVersion", "CreateAutoScalingGroup", "CreateFleet",
               "RequestSpotInstances", "RequestSpotFleet"]
DEFAULT_SEVERITY = "medium"
MANY = 10
_FAMILY = re.compile(r"^(p|g|gr|inf|trn|dl|f|vt)\d", re.I)


def _found(value, out, depth=0):
    if depth > 12:
        return
    if isinstance(value, dict):
        for key, inner in value.items():
            if key in ("instanceType", "InstanceType") and isinstance(inner, str):
                out.append(inner)
            else:
                _found(inner, out, depth + 1)
    elif isinstance(value, list):
        for inner in value:
            _found(inner, out, depth + 1)


def _types(record):
    out = []
    _found(record.deepget("requestParameters"), out)
    _found(record.deepget("responseElements"), out)
    return out


def _accelerated(kind):
    return bool(_FAMILY.match(kind or ""))


def _count(record):
    items = record.deepget("responseElements.instancesSet.items")
    if isinstance(items, list) and items:
        return len(items)
    for path in ("requestParameters.maxSize", "requestParameters.desiredCapacity", "requestParameters.instanceCount",
                 "requestParameters.CreateFleetRequest.TargetCapacitySpecification.TotalTargetCapacity",
                 "requestParameters.spotFleetRequestConfig.targetCapacity"):
        try:
            value = int(record.deepget(path) or 0)
        except (TypeError, ValueError):
            value = 0
        if value:
            return value
    try:
        return int(record.deepget("requestParameters.instancesSet.items")[0].get("maxCount") or 1)
    except (TypeError, IndexError, AttributeError, ValueError):
        return 1


def _attempt(record):
    code = str(record.deepget("errorCode") or "")
    return "dry run" if "DryRunOperation" in code else ("refused" if code else "")


def detect(record):
    return record.deepget("eventName") in EVENT_NAMES and any(_accelerated(t) for t in _types(record))


def severity(record):
    return "high" if _count(record) >= MANY else "medium"


def target(record):
    kinds = sorted({t for t in _types(record) if _accelerated(t)})
    return ", ".join(kinds) or None


def title(record):
    name, n = record.deepget("eventName"), _count(record)
    attempt = _attempt(record)
    if name in ("CreateLaunchTemplate", "CreateLaunchTemplateVersion"):
        said = f"Launch template set up for instances with accelerators: {target(record)}"
    elif name == "CreateAutoScalingGroup":
        said = f"Auto Scaling group of up to {n} instance(s) with accelerators: {target(record)}"
    elif name == "RunInstances" and not attempt:
        said = f"{n} instance(s) with accelerators launched: {target(record)}"
    else:
        said = f"{n} instance(s) with accelerators asked for: {target(record)}"
    return f"Dry run: {said}" if attempt == "dry run" else said


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1496", "T1496.001"]
