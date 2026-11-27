# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Console sign-in without MFA.

What it notices, what to check, what it can't see and the events it reads: console_login_without_mfa.yml.
Exported from Owlwatch's detection library at v0.81.0, commit f1fa2cc."""

ID = "console_login_without_mfa"
EVENT_NAMES = ["ConsoleLogin"]
DEFAULT_SEVERITY = "high"
OUTCOME_AWARE = True


def detect(record):
    if record.deepget("eventName") != "ConsoleLogin":
        return False
    if record.deepget("responseElements.ConsoleLogin") != "Success":
        return False
    if record.deepget("additionalEventData.SamlProviderArn"):
        return False
    if record.deepget("userIdentity.type") == "AssumedRole":
        return False
    return record.deepget("additionalEventData.MFAUsed") == "No"


_SSO_PATH = ":role/aws-reserved/sso.amazonaws.com/"


def _who(record):
    identity = record.deepget("userIdentity")
    identity = identity if isinstance(identity, dict) else {}
    arn = str(identity.get("arn") or "")
    resource = arn.split(":", 5)[5] if arn.count(":") >= 5 else ""
    issuer = str(record.deepget("userIdentity.sessionContext.sessionIssuer.arn") or "")
    if identity.get("type") == "Root" or resource == "root":
        shown = "the root user"
    elif resource.startswith("assumed-role/"):
        role, _, session = resource[len("assumed-role/"):].partition("/")
        shown = session if session and _SSO_PATH in issuer else f"{role}/{session}" if session else role
    elif resource.startswith("federated-user/"):
        asked = record.deepget("userIdentity.sessionContext.sessionIssuer.userName") or issuer.rsplit("/", 1)[-1]
        shown = f"{asked}/{resource[len('federated-user/'):]}" if asked else resource
    else:
        shown = (identity.get("userName") or resource.rsplit("/", 1)[-1] or identity.get("invokedBy")
                 or identity.get("principalId") or "an unknown principal")
    own, account = record.deepget("recipientAccountId"), identity.get("accountId")
    if own and account and str(own) != str(account):
        shown = f"{shown} (account {account})"
    return str(shown)


def title(record):
    return f"{_who(record)} signed in to the console without MFA"


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["8.4.1", "8.4.2", "10.4.1"], "cis_aws": ["1.9", "4.2"]}
MITRE_ATTACK = ["T1078.004"]
