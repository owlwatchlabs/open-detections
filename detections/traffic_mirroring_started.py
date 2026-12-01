# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Network traffic copied.

What it notices, what to check, what it can't see and the events it reads: traffic_mirroring_started.yml.
Exported from Owlwatch's detection library at v0.88.0, commit d1f9480."""

ID = "traffic_mirroring_started"
EVENT_NAMES = ["CreateTrafficMirrorSession", "ModifyTrafficMirrorSession", "CreateTrafficMirrorTarget"]
DEFAULT_SEVERITY = "high"


def _rp(record, *keys):
    wrapper = f"{record.deepget('eventName')}Request"
    for key in keys:
        for path in (f"requestParameters.{wrapper}.{key}", f"requestParameters.{key}"):
            value = record.deepget(path)
            if value:
                return str(value)
    return ""


def detect(record):
    return record.deepget("eventSource") in (None, "ec2.amazonaws.com") and record.deepget("eventName") in EVENT_NAMES


def severity(record):
    return "high" if record.deepget("eventName") == "CreateTrafficMirrorSession" else "medium"


def target(record):
    name = record.deepget("eventName")
    if name == "CreateTrafficMirrorTarget":
        return (_rp(record, "NetworkInterfaceId", "networkInterfaceId", "NetworkLoadBalancerArn", "networkLoadBalancerArn",
                    "GatewayLoadBalancerEndpointId", "gatewayLoadBalancerEndpointId") or None)
    if name == "ModifyTrafficMirrorSession":
        return _rp(record, "TrafficMirrorSessionId", "trafficMirrorSessionId") or None
    return _rp(record, "NetworkInterfaceId", "networkInterfaceId") or None


def title(record):
    name = record.deepget("eventName")
    if name == "CreateTrafficMirrorSession":
        to = _rp(record, "TrafficMirrorTargetId", "trafficMirrorTargetId") or "(not said)"
        return f"Network traffic of {target(record) or '(not said)'} mirrored to {to}"
    if name == "ModifyTrafficMirrorSession":
        return f"Traffic mirror session changed: {target(record) or '(not said)'}"
    return f"Traffic mirror target made: {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1040", "T1020.001"]
