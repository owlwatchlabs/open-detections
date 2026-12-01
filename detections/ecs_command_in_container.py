# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Command run inside a container.

What it notices, what to check, what it can't see and the events it reads: ecs_command_in_container.yml.
Exported from Owlwatch's detection library at v0.89.0, commit 054b0f0."""

ID = "ecs_command_in_container"
SOURCE = "ecs.amazonaws.com"
EVENT_NAMES = ["ExecuteCommand"]
DEFAULT_SEVERITY = "medium"


def _params(record):
    params = record.deepget("requestParameters")
    return params if isinstance(params, dict) else {}


def detect(record):
    return record.deepget("eventSource") == SOURCE and record.deepget("eventName") in EVENT_NAMES


def target(record):
    return str(_params(record).get("task") or "") or None


def title(record):
    params = _params(record)
    task = str(params.get("task") or "?").rsplit("/", 1)[-1]
    cluster = str(params.get("cluster") or "default").rsplit("/", 1)[-1]
    command = str(params.get("command") or "?")[:200]
    container = f" in container {params['container']}" if params.get("container") else ""
    return f"Command run{container} of task {task} (cluster {cluster}): {command}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1609"]
