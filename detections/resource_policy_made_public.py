# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Resource opened to anyone.

What it notices, what to check, what it can't see and the events it reads: resource_policy_made_public.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

import json

ID = "resource_policy_made_public"
EVENT_NAMES = ["SetTopicAttributes", "CreateTopic", "SetQueueAttributes", "CreateQueue", "PutResourcePolicy",
               "SetRepositoryPolicy", "PutKeyPolicy", "CreateKey"]
DEFAULT_SEVERITY = "high"

_WHERE = {
    ("sns.amazonaws.com", "SetTopicAttributes"): ("attributeValue", "topicArn", "SNS topic"),
    ("sns.amazonaws.com", "CreateTopic"): ("attributes.Policy", "name", "SNS topic"),
    ("sqs.amazonaws.com", "SetQueueAttributes"): ("attributes.Policy", "queueUrl", "SQS queue"),
    ("sqs.amazonaws.com", "CreateQueue"): ("attributes.Policy", "queueName", "SQS queue"),
    ("secretsmanager.amazonaws.com", "PutResourcePolicy"): ("resourcePolicy", "secretId", "secret"),
    ("ecr.amazonaws.com", "SetRepositoryPolicy"): ("policyText", "repositoryName", "container repository"),
    ("ecr-public.amazonaws.com", "SetRepositoryPolicy"): ("policyText", "repositoryName", "public container repository"),
    ("kms.amazonaws.com", "PutKeyPolicy"): ("policy", "keyId", "KMS key"),
    ("kms.amazonaws.com", "CreateKey"): ("policy", "description", "KMS key"),
}
_CRITICAL = {"secret", "KMS key"}
_NARROWING = {"aws:sourcearn", "aws:sourceaccount", "aws:sourceowner", "aws:principalorgid", "aws:principalaccount",
              "aws:principalorgpaths", "aws:principalarn", "kms:calleraccount", "aws:sourcevpc", "aws:sourcevpce"}


def _which(record):
    return _WHERE.get((record.deepget("eventSource"), record.deepget("eventName")))


def _raw(record):
    which = _which(record)
    if which is None:
        return None
    if record.deepget("eventName") == "SetTopicAttributes" and record.deepget("requestParameters.attributeName") != "Policy":
        return None
    return record.deepget("requestParameters." + which[0])


def _policy(record):
    raw = _raw(record)
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            return None
    return raw if isinstance(raw, dict) else None


def _unseen(record):
    return record.deepget("eventSource") == "secretsmanager.amazonaws.com" and record.deepget("eventName") == "PutResourcePolicy" and _raw(record) is None


def _narrows(condition):
    if not isinstance(condition, dict):
        return False
    for operator, pairs in condition.items():
        if not isinstance(pairs, dict):
            continue
        for key, value in pairs.items():
            values = value if isinstance(value, list) else [value]
            if str(key).lower() in _NARROWING and values and all(isinstance(v, str) and v and "*" not in v for v in values):
                return True
    return False


def _open_to_anyone(policy):
    statements = policy.get("Statement", [])
    for s in statements if isinstance(statements, list) else [statements]:
        if not isinstance(s, dict) or s.get("Effect") != "Allow" or _narrows(s.get("Condition")):
            continue
        p = s.get("Principal")
        if p == "*":
            return True
        if isinstance(p, dict):
            aws = p.get("AWS")
            if aws == "*" or (isinstance(aws, list) and "*" in aws):
                return True
    return False


def detect(record):
    if _unseen(record):
        return True
    policy = _policy(record)
    return policy is not None and _open_to_anyone(policy)


def severity(record):
    if _unseen(record):
        return "medium"
    which = _which(record)
    return "critical" if which and which[2] in _CRITICAL else "high"


def target(record):
    which = _which(record)
    return record.deepget("requestParameters." + which[1]) if which else None


def title(record):
    which = _which(record)
    if _unseen(record):
        return f"Secret's policy changed, policy not shown: {target(record) or '(not said)'}"
    return f"{(which[2] if which else 'Resource').capitalize()} opened to anyone: {target(record) or '(not said)'}"


FRAMEWORKS = {"soc2": ["CC6.6", "CC7.1", "CC7.2"], "pci": ["1.4.2", "10.4.1"], "cis_aws": ["4.8"]}
MITRE_ATTACK = ["T1530"]
