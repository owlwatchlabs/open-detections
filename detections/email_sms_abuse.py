# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""Account set up to send email or texts.

What it notices, what to check, what it can't see and the events it reads: email_sms_abuse.yml.
Exported from Owlwatch's detection library at v0.83.0, commit 2c9b8c8."""

ID = "email_sms_abuse"
DEFAULT_SEVERITY = "medium"
_SES = "ses.amazonaws.com"
_SNS = "sns.amazonaws.com"
_IDENTITY = {"CreateEmailIdentity", "VerifyEmailIdentity", "VerifyEmailAddress", "VerifyDomainIdentity"}
_SENDING_ON = {"UpdateAccountSendingEnabled", "PutAccountSendingAttributes"}
_SES_EVENTS = _IDENTITY | _SENDING_ON | {"PutAccountDetails"}
_SNS_EVENTS = {"SetSMSAttributes", "CreateSMSSandboxPhoneNumber"}
EVENT_NAMES = sorted(_SES_EVENTS | _SNS_EVENTS)


def _rp(record, *keys):
    for key in keys:
        for name in (key, key[:1].lower() + key[1:]):
            value = record.deepget(f"requestParameters.{name}")
            if value not in (None, ""):
                return value
    return None


def _true(value):
    return value is True or str(value).lower() == "true"


def _by_aws(record):
    if record.deepget("eventType") == "AwsServiceEvent" or record.deepget("userIdentity.type") == "AWSService":
        return True
    return str(record.deepget("userIdentity.invokedBy") or "").endswith(".amazonaws.com")


def detect(record):
    name, source = record.deepget("eventName"), record.deepget("eventSource")
    if name in _SES_EVENTS:
        if source not in (None, _SES):
            return False
    elif name in _SNS_EVENTS:
        if source not in (None, _SNS):
            return False
    else:
        return False
    if _by_aws(record):
        return False
    if name in _SENDING_ON:
        return _true(_rp(record, "Enabled", "SendingEnabled"))
    return True


def severity(record):
    if record.deepget("eventName") == "PutAccountDetails" and _true(_rp(record, "ProductionAccessEnabled")):
        return "high"
    return "medium"


def _identity(record):
    return str(_rp(record, "EmailIdentity", "EmailAddress", "Domain") or "(not said)")


def title(record):
    name = record.deepget("eventName")
    if name == "PutAccountDetails":
        site = _rp(record, "WebsiteURL")
        asked = "production access requested" if _true(_rp(record, "ProductionAccessEnabled")) else "account details filed"
        return f"SES {asked}" + (f" for {site}" if site else "")
    if name in _SENDING_ON:
        return "SES sending turned back on"
    if name in _IDENTITY:
        return f"SES sending identity added: {_identity(record)}"
    if name == "SetSMSAttributes":
        attributes = _rp(record, "Attributes")
        said = ", ".join(sorted(attributes)) if isinstance(attributes, dict) and attributes else "(not said)"
        return f"SNS text message settings changed: {said}"
    return "Phone number added to the SNS text message sandbox"


def target(record):
    return record.deepget("recipientAccountId") or record.deepget("userIdentity.accountId")


FRAMEWORKS = {"soc2": ["CC7.2"], "pci": ["10.4.1"]}
MITRE_ATTACK = ["T1496", "T1496.004"]
