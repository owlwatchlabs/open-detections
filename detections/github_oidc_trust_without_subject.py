# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Role open to any GitHub repository.

What it notices, what to check, what it can't see and the events it reads: github_oidc_trust_without_subject.yml.
Exported from Owlwatch's detection library at v0.85.0, commit 84e7945."""

import fnmatch
import json
import re
import urllib.parse

ID = "github_oidc_trust_without_subject"
EVENT_NAMES = ["CreateRole", "UpdateAssumeRolePolicy"]
DEFAULT_SEVERITY = "critical"

_HOST = "token.actions.githubusercontent.com"
_SUB = f"{_HOST}:sub"
_ACTION = "sts:assumerolewithwebidentity"
_OWNER_CLAIMS = ("repo", "repository", "repository_owner", "repository_owner_id", "repository_id")
_POSITIVE = re.compile(r"(forallvalues:|foranyvalue:)?string(equals|like)(ignorecase)?(ifexists)?")
_NEGATIVE = re.compile(r"(forallvalues:|foranyvalue:)?string(notequals|notlike)(ignorecase)?(ifexists)?")
_WILD = re.compile(r"[*?]")


def _document(record):
    raw = record.deepget("requestParameters.assumeRolePolicyDocument") or record.deepget("requestParameters.policyDocument")
    if isinstance(raw, str):
        text = raw.strip()
        if text.startswith("%7B") or text.startswith("%7b"):
            text = urllib.parse.unquote(text)
        try:
            raw = json.loads(text)
        except ValueError:
            return None
    return raw if isinstance(raw, dict) else None


def _list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _trusts_github(statement):
    federated = (statement.get("Principal") or {}).get("Federated") if isinstance(statement.get("Principal"), dict) else None
    if not any(isinstance(f, str) and f.rstrip("/").lower().endswith(_HOST) for f in _list(federated)):
        return False
    return any(isinstance(a, str) and fnmatch.fnmatchcase(_ACTION, a.lower()) for a in _list(statement.get("Action")))


def _owner(value):
    if not isinstance(value, str) or not value:
        return ""
    parts = value.split(":")
    for claim, held in zip(parts[0::2], parts[1::2]):
        if _WILD.search(claim):
            return ""
        if claim in _OWNER_CLAIMS:
            owner = held.split("/", 1)[0].split("@", 1)[0] if claim in ("repo", "repository") else held
            return "" if not owner or _WILD.search(owner) else f"{claim}:{owner}"
        if _WILD.search(held):
            return ""
    return ""


def _how_open(statement):
    condition = statement.get("Condition") if isinstance(statement.get("Condition"), dict) else {}
    held, negative, unknown = [], False, False
    for operator, keys in condition.items():
        if not isinstance(keys, dict):
            continue
        for key, values in keys.items():
            if not isinstance(key, str) or key.lower() != _SUB:
                continue
            op = str(operator).lower()
            if _POSITIVE.fullmatch(op):
                held.append(_list(values))
            elif _NEGATIVE.fullmatch(op):
                negative = True
            else:
                unknown = True
    if held:
        values = [v for vs in held for v in vs]
        if values and all(_owner(v) for v in values):
            return None
        opened = next((v for v in values if not _owner(v)), None)
        return f"sub {opened[:80]!r} holds no owner" if isinstance(opened, str) else "sub holds no owner"
    if negative:
        return "sub only in a condition that names who is kept out"
    if unknown:
        return "sub only in a condition this doesn't read"
    return "no sub condition"


def _open(record):
    document = _document(record)
    if not document:
        return None
    for statement in _list(document.get("Statement")):
        if isinstance(statement, dict) and statement.get("Effect") == "Allow" and _trusts_github(statement):
            why = _how_open(statement)
            if why:
                return why
    return None


def detect(record):
    if record.deepget("eventSource", "iam.amazonaws.com") != "iam.amazonaws.com":
        return False
    return record.deepget("eventName") in EVENT_NAMES and _open(record) is not None


def target(record):
    return record.deepget("requestParameters.roleName")


def title(record):
    made = "made" if record.deepget("eventName") == "CreateRole" else "re-trusted"
    return f"Role {target(record) or '(not said)'} {made} for GitHub Actions of any repository: {_open(record) or 'sub not read'}"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1098.003", "T1098"]
