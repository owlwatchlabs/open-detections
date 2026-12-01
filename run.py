"""Run the rules on your own CloudTrail events, one JSON line per alert.

    python3 run.py logs/                 CloudTrail's .json.gz files, as S3 delivers them (a folder is read whole)
    python3 run.py events.jsonl          one event per line
    aws cloudtrail lookup-events --output json | python3 run.py -
    python3 run.py --only root_account_used logs/
    python3 run.py samples/              the samples, which are CloudTrail log files too
    python3 run.py --html report.html logs/   the same lines, and the alerts as one page to open in a browser (page.py)
    python3 run.py --allow allow.json logs/   without the alerts you've listed as expected, each with its why

It reads:
- a file of {"Records": [...]}, as CloudTrail writes to S3 (.json or .json.gz);
- lookup-events output, {"Events": [{"CloudTrailEvent": "..."}]};
- EventBridge events (their "detail");
- one event, a list of events, or one event per line.

Each alert names, in this order: the detection, severity, title, time, who, call, account, region, from, resource,
error and event id. Every value is read from the event itself; a key with nothing to say is left out. A call AWS
refused, or that failed, is said as Owlwatch says it: see adjust_for_outcome() below.

An allow file (--allow) skips alerts you've decided are expected: each entry names a rule or *, values to match and
its why. It is checked whole before any event is read, an allowed alert is counted on standard error, and the rules
whose files say ALLOWLIST = False can't be allowed.

It only reads the files it is given and writes to standard output, and with --html the one page it's told to.
Python 3.12 standard library only.
"""
import argparse
import fnmatch
import gzip
import importlib.util
import json
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import page  # noqa: E402
from record import Record  # noqa: E402

SUFFIXES = (".json", ".jsonl", ".json.gz", ".jsonl.gz")
KEYS = ("detection", "severity", "title", "time", "who", "call", "account", "region", "from", "resource", "error",
        "eventID")


def load_rules(folder=HERE / "detections", only=()):
    rules = []
    for path in sorted(pathlib.Path(folder).glob("*.py")):
        if only and path.stem not in only:
            continue
        spec = importlib.util.spec_from_file_location(f"open_rule_{path.stem}", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        rules.append(module)
    missing = set(only) - {rule.ID for rule in rules}
    if missing:
        raise SystemExit(f"no such detection: {', '.join(sorted(missing))}")
    return rules


def events_in(value):
    """The CloudTrail events a decoded JSON value holds."""
    if isinstance(value, list):
        for item in value:
            yield from events_in(item)
    elif isinstance(value, dict):
        if isinstance(value.get("Records"), list):
            yield from events_in(value["Records"])
        elif isinstance(value.get("Events"), list):
            for item in value["Events"]:
                text = item.get("CloudTrailEvent") if isinstance(item, dict) else None
                if isinstance(text, str):
                    yield from events_in(json.loads(text))
        elif isinstance(value.get("detail"), dict) and "detail-type" in value:
            yield from events_in(value["detail"])
        elif "eventName" in value:
            yield value


def read_text(text):
    text = text.strip()
    if not text:
        return
    try:
        yield from events_in(json.loads(text))
    except ValueError:
        for line in text.splitlines():                       # one event per line
            if line.strip():
                yield from events_in(json.loads(line))


def files(source):
    """The files a source names: a folder's CloudTrail files, or the one file."""
    path = pathlib.Path(source)
    return sorted(p for p in path.rglob("*") if p.is_file() and p.name.endswith(SUFFIXES)) if path.is_dir() else [path]


def read_lines(handle):
    """A .jsonl file, one event per line, read a line at a time so a large one needs little memory. A file whose first
    line isn't a whole JSON value is read whole instead (a pretty-printed file named .jsonl)."""
    first = ""
    for first in handle:
        if first.strip():
            break
    try:
        value = json.loads(first) if first.strip() else None
    except ValueError:
        yield from read_text(first + handle.read())
        return
    if value is not None:
        yield from events_in(value)
    for line in handle:
        if line.strip():
            yield from events_in(json.loads(line))


def read(source):
    if source == "-":
        yield from read_text(sys.stdin.read())
        return
    for p in files(source):
        opener = gzip.open if p.name.endswith(".gz") else open
        with opener(p, "rt", encoding="utf-8") as handle:
            yield from read_lines(handle) if p.name.endswith((".jsonl", ".jsonl.gz")) else read_text(handle.read())


# ---------------------------------------------------------------- as Owlwatch's engine says it
# Copied from Owlwatch's detection engine at v0.200.0, modules/router/src/framework/cloudtrail.py: TARGET_BY_SOURCE,
# service_name(), denied_resource_arn(), _name_from_arn(), _denied_target(), extract_target(), outcome() and
# adjust_for_outcome(). Only their CloudTrail branches: run.py reads nothing else. A change here follows one there.

TARGET_BY_SOURCE = {
    "s3.amazonaws.com":       {"_default": ["requestParameters.bucketName"]},
    "ec2.amazonaws.com":      {
        # a new group's id is assigned by AWS, so it's only in the response
        "CreateSecurityGroup": ["responseElements.groupId", "requestParameters.groupName"],
        "_default": ["requestParameters.groupId"],
    },
    "kms.amazonaws.com":      {"_default": ["requestParameters.keyId"]},
    "rds.amazonaws.com":      {"_default": ["requestParameters.dBSnapshotIdentifier",
                                            "requestParameters.dBClusterSnapshotIdentifier"]},
    "cloudtrail.amazonaws.com": {"_default": ["requestParameters.name"]},
    "signin.amazonaws.com":   {"_default": ["userIdentity.userName", "userIdentity.arn"]},
    "organizations.amazonaws.com": {
        "DeletePolicy":                   ["requestParameters.policyId"],
        "DetachPolicy":                   ["requestParameters.policyId"],
        "AttachPolicy":                   ["requestParameters.policyId"],
        "UpdatePolicy":                   ["requestParameters.policyId"],
        "DisablePolicyType":              ["requestParameters.rootId"],
        "CreateAccount":                  ["requestParameters.accountName", "requestParameters.email"],
        "InviteAccountToOrganization":    ["requestParameters.target.id"],
        "RemoveAccountFromOrganization":  ["requestParameters.accountId"],
        # LeaveOrganization has no resource parameter: a member leaving names no target
        "_default":                       ["requestParameters.policyId", "requestParameters.accountId"],
    },
    "guardduty.amazonaws.com": {
        "_default": ["requestParameters.detectorId"],
    },
    "config.amazonaws.com": {
        "StopConfigurationRecorder":   ["requestParameters.configurationRecorderName"],
        "DeleteConfigurationRecorder": ["requestParameters.configurationRecorderName"],
        "DeleteDeliveryChannel":       ["requestParameters.deliveryChannelName"],
        "_default":                    ["requestParameters.configurationRecorderName"],
    },
    "ec2-instance-connect.amazonaws.com": {
        "_default": ["requestParameters.instanceId"],
    },
    "iam.amazonaws.com": {
        "CreateAccessKey":   ["responseElements.accessKey.userName", "requestParameters.userName"],
        "AttachRolePolicy":  ["requestParameters.roleName"],
        "PutRolePolicy":     ["requestParameters.roleName"],
        "AttachGroupPolicy": ["requestParameters.groupName"],
        "PutGroupPolicy":    ["requestParameters.groupName"],
        "CreatePolicy":      ["responseElements.policy.policyName",
                              "requestParameters.policyName"],
        "CreatePolicyVersion": ["requestParameters.policyArn"],
        "_default":          ["requestParameters.userName", "requestParameters.roleName"],
    },
}

# "... is not authorized to perform: <action> on resource: <arn> because ..." or
# "... with an explicit deny in a service control policy ...". Some services quote
# the ARN; older IAM messages name the resource as "user bob" instead of an ARN.
_DENIED_ARN = re.compile(r'on resource: "?(arn:aws[a-z-]*:[^\s"]+)')
_DENIED_IAM_NAME = re.compile(r"on resource: (?:user|role|group) ([\w+=,.@-]+)")

# ARN services accepted for an event's service, besides its own: sts:AssumeRole is refused on an IAM role
_ARN_SERVICES = {"sts": {"iam"}}

# ARN resource types whose target is the name or id, which is what the table above returns for the same resource
# when the call succeeds. Other types keep the whole ARN, e.g. IAM policies (the table uses policyArn).
_NAMED_ARN_TYPES = {
    ("iam", "user"), ("iam", "role"), ("iam", "group"),
    ("ec2", "security-group"), ("ec2", "instance"),
    ("events", "rule"), ("cloudtrail", "trail"), ("lambda", "function"),
    ("rds", "snapshot"), ("rds", "cluster-snapshot"), ("guardduty", "detector"),
    ("organizations", "policy"), ("organizations", "account"), ("organizations", "root"),
}

SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")
_PREFIX = {"DENIED": "BLOCKED attempt: ", "FAILED": "FAILED attempt: "}


def service_name(record):
    """'iam' for 'iam.amazonaws.com'; None if eventSource is missing."""
    src = record.deepget("eventSource")
    return str(src).split(".", 1)[0] if src else None


def denied_resource_arn(record):
    """ARN of the resource a refused call named in errorMessage, or None: only for calls with an errorCode, and only
    an ARN of the call's own service (or one in _ARN_SERVICES)."""
    if not record.deepget("errorCode"):
        return None
    match = _DENIED_ARN.search(str(record.deepget("errorMessage") or ""))
    if not match:
        return None
    arn = match.group(1).rstrip(".,;")
    parts = arn.split(":", 5)
    service = service_name(record)
    if len(parts) < 6 or not parts[5] or (parts[2] != service and parts[2] not in _ARN_SERVICES.get(service, ())):
        return None
    return arn


def _name_from_arn(arn):
    _, _, service, _, _, resource = arn.split(":", 5)
    if service == "s3":
        return resource.split("/", 1)[0] or arn          # the bucket (bucketName), also for an object
    kind, sep, rest = resource.partition("/")
    if not sep:
        kind, sep, rest = resource.partition(":")        # lambda function:name[:qualifier], rds snapshot:name
    if not rest or (service, kind) not in _NAMED_ARN_TYPES:
        return arn
    return rest.split(":", 1)[0] if service == "lambda" else rest.rsplit("/", 1)[-1]


def _denied_target(record):
    arn = denied_resource_arn(record)
    if arn:
        return _name_from_arn(arn)
    if record.deepget("errorCode") and service_name(record) == "iam":
        match = _DENIED_IAM_NAME.search(str(record.deepget("errorMessage") or ""))
        if match:
            return match.group(1).rstrip(".,;")
    return None


def extract_target(record):
    """What a call was about, from where its service names it, else from a refused call's errorMessage."""
    src = record.deepget("eventSource")
    if src:
        svc = TARGET_BY_SOURCE.get(src) or {}
        name = record.deepget("eventName")
        for path in (svc.get(name) or svc.get("_default", [])):
            v = record.deepget(path)
            if v:
                return v
        # a refused call: requestParameters may be null, the resource is in errorMessage
        return _denied_target(record)
    return None


def outcome(record):
    """SUCCESS if the call succeeded, DENIED if AWS refused it (IAM, an SCP), else FAILED."""
    code = record.deepget("errorCode")
    if code is None:
        # a failed console sign-in has no errorCode, only this response field
        if record.deepget("responseElements.ConsoleLogin") == "Failure":
            return "FAILED"
        # Identity Center's sign-in says how it went in serviceEventDetails, under the event's own name
        # ({"CredentialVerification": "Success"}). Anything said there that is not a success is not one.
        if record.deepget("eventType") == "AwsServiceEvent":
            details = record.deepget("serviceEventDetails")
            said = details.get(record.deepget("eventName")) if isinstance(details, dict) else None
            if isinstance(said, str) and said.lower() != "success":
                return "FAILED"
        return "SUCCESS"
    lowered = str(code).lower()
    return "DENIED" if ("denied" in lowered or "unauthorized" in lowered) else "FAILED"


def adjust_for_outcome(severity, title, record, outcome_aware=False):
    """(severity, title) for a call that may not have succeeded. A rule rates the action as if it happened; unless it
    sets OUTCOME_AWARE = True (it rates failed and refused calls itself), a refused call is one level lower with
    "BLOCKED attempt: " before its title (nothing happened, but someone with credentials tried), and a call that
    failed for another reason is low with "FAILED attempt: " (nothing happened)."""
    result = outcome(record)
    if outcome_aware or result == "SUCCESS":
        return severity, title
    level = str(severity or "").lower()
    if result == "DENIED":
        if level in SEVERITY_ORDER:
            level = SEVERITY_ORDER[max(1, SEVERITY_ORDER.index(level) - 1)] if level != "informational" else level
    else:
        level = "low" if level != "informational" else level
    title = str(title or "")
    if not title.lower().startswith(("blocked attempt", "failed attempt")):
        title = _PREFIX[result] + title
    return level or severity, title


# ---------------------------------------------------------------- one alert line

def _said(value):
    """A value worth a key: not missing, not empty."""
    return value not in (None, "", [], {})


def who(record):
    """userIdentity.arn as the event gives it; with no ARN, the identity's type and principalId, or the AWS service
    that made the call."""
    arn = record.deepget("userIdentity.arn")
    if _said(arn):
        return str(arn)
    kind = record.deepget("userIdentity.type")
    name = record.deepget("userIdentity.principalId") or record.deepget("userIdentity.invokedBy")
    if _said(name):
        return f"{kind} {name}" if _said(kind) else str(name)
    return None


def call(record):
    """The service and eventName, as in iam:CreateAccessKey."""
    service, name = service_name(record), record.deepget("eventName")
    return f"{service}:{name}" if service and name else None


def resource(rule, record):
    """What the call acted on, as the event names it: the rule's own target(), else where the call's service names
    it, else what a refused call's errorMessage names."""
    found = None
    if hasattr(rule, "target"):
        try:
            found = rule.target(record)
        except Exception:                                    # a rule's target() failing doesn't lose the alert
            found = None
    found = found or extract_target(record)
    return str(found) if _said(found) else None


def judge(rule, event):
    """The alert one rule raises on one event, as a dict in the line's order, or None."""
    names = getattr(rule, "EVENT_NAMES", None)
    if names is not None and event.get("eventName") not in names:
        return None
    record = Record(event)
    if not rule.detect(record):
        return None
    severity = (rule.severity(record) if hasattr(rule, "severity") else None) or getattr(rule, "DEFAULT_SEVERITY", "medium")
    title = (rule.title(record) if hasattr(rule, "title") else None) or rule.ID
    severity, title = adjust_for_outcome(severity, title, record, getattr(rule, "OUTCOME_AWARE", False) is True)
    values = {
        "detection": rule.ID, "severity": severity, "title": title, "time": record.deepget("eventTime"),
        "who": who(record), "call": call(record), "account": record.deepget("recipientAccountId"),
        "region": record.deepget("awsRegion"), "from": record.deepget("sourceIPAddress"),
        "resource": resource(rule, record), "error": record.deepget("errorCode"), "eventID": record.deepget("eventID"),
    }
    return {key: values[key] for key in KEYS if _said(values[key])}


def alerts(rules, events):
    """("alert", line) or ("failed", why) for these events, each event read by every rule in turn."""
    for event in events:
        for rule in rules:
            try:
                alert = judge(rule, event)
            except Exception as error:                   # one rule's failure doesn't stop the others
                yield "failed", f"{rule.ID} failed on event {event.get('eventID')}: {type(error).__name__}"
                continue
            if alert:
                yield "alert", json.dumps(alert)


# ---------------------------------------------------------------- --allow: what you've decided is expected

ALLOW_KEYS = ("who", "call", "account", "region", "from", "resource")


def never_allowed(rules):
    """The rules no allow entry may hide: their files say ALLOWLIST = False."""
    return {rule.ID for rule in rules if getattr(rule, "ALLOWLIST", True) is False}


def read_allow(path, rules):
    """The entries of an allow file, checked whole before any event is read: a typo stops the run rather than allowing
    nothing, or everything."""
    name = pathlib.Path(path).name
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(f"{name}: can't read it as JSON ({type(error).__name__})")
    if not isinstance(data, dict) or set(data) != {"allow"} or not isinstance(data["allow"], list):
        raise SystemExit(f'{name}: it should be {{"allow": [ ... ]}}')
    known, never = {rule.ID for rule in rules}, never_allowed(rules)
    for number, entry in enumerate(data["allow"], 1):
        where = f"{name}, entry {number}"
        if not isinstance(entry, dict):
            raise SystemExit(f"{where}: an entry is an object")
        unknown = sorted(set(entry) - {"detection", "why", *ALLOW_KEYS})
        if unknown:
            raise SystemExit(f"{where}: unknown key {unknown[0]!r}")
        if not all(isinstance(value, str) and value.strip() for value in entry.values()):
            raise SystemExit(f"{where}: every value is a non-empty string")
        if "why" not in entry:
            raise SystemExit(f"{where}: no why")
        detection = entry.get("detection")
        if detection is None or detection != "*" and detection not in known:
            raise SystemExit(f"{where}: detection is a rule's id or *" + (f", and there's no rule {detection!r}"
                                                                           if detection else ""))
        if detection in never:
            raise SystemExit(f"{where}: {detection} can't be allowed (its file says ALLOWLIST = False)")
        if not any(set(entry[key]) - set("*?") for key in ALLOW_KEYS if key in entry):
            raise SystemExit(f"{where}: it names nothing to match (one of {', '.join(ALLOW_KEYS)}, and not only * or ?)")
    return data["allow"]


def allowed_by(alert, entries, never):
    """The number of the first entry that matches this alert, or None. An entry matches when its rule is the alert's
    (or *) and every value it names matches the alert's, exactly or as a pattern; a value the alert doesn't have
    matches nothing."""
    if alert["detection"] in never:
        return None
    for number, entry in enumerate(entries):
        if entry["detection"] not in ("*", alert["detection"]):
            continue
        if all(key in alert and fnmatch.fnmatchcase(str(alert[key]), entry[key]) for key in ALLOW_KEYS if key in entry):
            return number
    return None


def allowed_line(name, entries, counts):
    """Standard error's last line: the total, the file, and each entry that allowed something."""
    each = "; ".join(f"{entry['detection']} ({', '.join(f'{k} {entry[k]}' for k in ALLOW_KEYS if k in entry)}) {n}"
                     for entry, n in zip(entries, counts) if n)
    total = sum(counts)
    return f"{total} alert{'' if total == 1 else 's'} allowed by {name}" + (f": {each}" if each else "")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the open detections on CloudTrail events.")
    parser.add_argument("sources", nargs="+", help="files or folders of CloudTrail events, or - for standard input")
    parser.add_argument("--only", action="append", default=[], help="run only this detection (may be given again)")
    parser.add_argument("--html", metavar="PATH", help="also write the alerts as one page to open in a browser")
    parser.add_argument("--allow", metavar="FILE",
                        help="skip the alerts this JSON file says you expect, each with its why")
    args = parser.parse_args(argv)
    rules = load_rules(only=args.only)
    every = load_rules() if args.allow and args.only else rules     # an entry may name a rule --only leaves out
    entries = read_allow(args.allow, every) if args.allow else []
    never, allowed = never_allowed(every), [0] * len(entries)
    failed, found, counted = 0, [], [0]

    def counting(events):
        for event in events:
            counted[0] += 1
            yield event

    for source in args.sources:
        for kind, text in alerts(rules, counting(read(source))):
            if kind == "alert":
                if entries:
                    number = allowed_by(json.loads(text), entries, never)
                    if number is not None:
                        allowed[number] += 1
                        continue
                print(text)
                if args.html:                                # kept only for the page
                    found.append(json.loads(text))
            else:
                failed += 1
                print(text, file=sys.stderr)
    if args.allow:
        print(allowed_line(pathlib.Path(args.allow).name, entries, allowed), file=sys.stderr)
    if args.html:
        page.write(args.html, found, rules, args.sources, {s: len(files(s)) for s in args.sources if s != "-"},
                   counted[0], args.only, allowed={"file": pathlib.Path(args.allow).name, "count": sum(allowed)}
                   if args.allow else None)
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:                                  # piped into head or grep -m1: what was read is enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
