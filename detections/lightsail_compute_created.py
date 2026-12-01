# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Lightsail servers created.

What it notices, what to check, what it can't see and the events it reads: lightsail_compute_created.yml.
Exported from Owlwatch's detection library at v0.88.0, commit d1f9480."""

ID = "lightsail_compute_created"
SOURCE = "lightsail.amazonaws.com"
EVENT_NAMES = ["CreateInstances", "CreateInstancesFromSnapshot", "CreateContainerService"]
DEFAULT_SEVERITY = "medium"


def _params(record):
    params = record.deepget("requestParameters")
    return params if isinstance(params, dict) else {}


def _names(record):
    params = _params(record)
    if record.deepget("eventName") == "CreateContainerService":
        return [str(params["serviceName"])] if params.get("serviceName") else []
    return [str(n) for n in params.get("instanceNames") or [] if n]


def detect(record):
    return record.deepget("eventSource") == SOURCE and record.deepget("eventName") in EVENT_NAMES


def target(record):
    names = _names(record)
    return names[0] if names else None


def title(record):
    params, names = _params(record), _names(record)
    shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
    region = record.deepget("awsRegion") or "?"
    if record.deepget("eventName") == "CreateContainerService":
        size = f"{params.get('power') or '?'} x{params.get('scale') or '?'}"
        return f"Lightsail container service {shown or '?'} created ({size}) in {region}"
    bundle = f" (bundle {params['bundleId']})" if params.get("bundleId") else ""
    many = f"{len(names)} Lightsail instances" if len(names) != 1 else "Lightsail instance"
    return f"{many} {shown or '?'} created{bundle} in {region}"


FRAMEWORKS = {"soc2": ["CC6.8", "CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1578.002"]
