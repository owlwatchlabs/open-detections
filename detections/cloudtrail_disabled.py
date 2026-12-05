# Copyright 2026 Owlwatch SAS
# SPDX-License-Identifier: Apache-2.0
"""CloudTrail stopped or changed.

What it notices, what to check, what it can't see and the events it reads: cloudtrail_disabled.yml.
Exported from Owlwatch's detection library at v0.91.0, commit cc1629c."""

try:
    from framework import earlier_calls
except ImportError:
    def earlier_calls(_record, _names, limit=3, **_):
        return []

ID = "cloudtrail_disabled"
EVENT_NAMES = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "PutBucketPolicy", "DeleteBucketPolicy"]
DEFAULT_SEVERITY = "critical"
ALLOWLIST = False

_DISABLING = {"StopLogging", "DeleteTrail"}
_UPDATE_TRAIL = (
    ("isMultiRegionTrail", "one region only"),
    ("includeGlobalServiceEvents", "no global services (IAM, STS)"),
    ("isOrganizationTrail", "not the whole organization"),
    ("enableLogFileValidation", "log file validation off"),
)
_CRITICAL_SETTINGS = ("one region only", "no global services (IAM, STS)")
_REDIRECT = (("s3BucketName", "logs sent to bucket"), ("kmsKeyId", "logs encrypted with key"),
             ("cloudWatchLogsLogGroupArn", "logs sent to log group"), ("cloudWatchLogsRoleArn", "logs delivered with role"))
_STRONG_REDIRECT = ("s3BucketName", "kmsKeyId")
_TRAIL_SERVICE = "cloudtrail.amazonaws.com"
_PUT = "s3:putobject"
_WAS = {"isMultiRegionTrail": "all regions", "includeGlobalServiceEvents": "with global services",
        "isOrganizationTrail": "the whole organization", "enableLogFileValidation": "on"}
_CREATED_WITH = {"isMultiRegionTrail": False, "includeGlobalServiceEvents": True, "isOrganizationTrail": False,
                 "enableLogFileValidation": False}
_before_of = {}


def _call_key(record):
    eid = record.deepget("eventID")
    if not eid:
        return None
    import json
    return (str(eid), str(record.deepget("eventTime")), str(record.deepget("eventName")), str(record.deepget("awsRegion")),
            str(record.deepget("recipientAccountId")), str(record.deepget("errorCode")),
            json.dumps(record.deepget("requestParameters"), sort_keys=True, default=str))
_OFF = (False, "false")
_NOISY_SOURCES = {"kms.amazonaws.com", "rdsdata.amazonaws.com"}
_DATA_EVENTS_TRAIL = "-data-events"
_S3_WRITES = {"PutObject", "CopyObject", "CreateMultipartUpload", "UploadPart", "UploadPartCopy"}
_DATA_EVENTS_FIELDS = {"resources.type": ("equals", ["AWS::S3::Object"]), "eventCategory": ("equals", ["Data"]),
                       "readOnly": ("equals", ["false"])}


def _list(value):
    if isinstance(value, dict) and isinstance(value.get("items"), list):
        value = value["items"]
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _advanced(selector):
    fields = {f.get("field"): f for f in _list(selector.get("fieldSelectors"))}
    if "Management" not in (fields.get("eventCategory", {}).get("equals") or []):
        return "not management"
    read_only = [str(v).lower() for v in (fields.get("readOnly", {}).get("equals") or [])]
    if read_only == ["true"]:
        return "read calls only"
    filtered = []
    for name, spec in fields.items():
        if name in ("eventCategory", "readOnly"):
            continue
        only_noisy = (name == "eventSource" and set(spec) - {"field"} == {"notEquals"}
                      and set(spec.get("notEquals") or []) <= _NOISY_SOURCES)
        if not only_noisy:
            filtered.append(str(name))
    return f"management events filtered by {', '.join(sorted(filtered))}" if filtered else None


def _selectors(rp):
    basic, advanced = _list(rp.get("eventSelectors")), _list(rp.get("advancedEventSelectors"))
    if not (basic or advanced):
        return []
    kept = ["read calls only" if s.get("readWriteType") == "ReadOnly" else None
            for s in basic if s.get("includeManagementEvents") not in _OFF]
    kept += [found for found in (_advanced(s) for s in advanced) if found != "not management"]
    if not kept:
        return ["no management events"]
    if None in kept:
        return []
    return sorted(set(kept))


def _owlwatch_data_events(rp):
    trail = str(rp.get("trailName") or rp.get("name") or "").rsplit(":trail/", 1)[-1]
    advanced = _list(rp.get("advancedEventSelectors"))
    if not trail.endswith(_DATA_EVENTS_TRAIL) or _list(rp.get("eventSelectors")) or len(advanced) != 1:
        return False
    fields = [{k: v for k, v in f.items() if v not in ([], None)} for f in _list(advanced[0].get("fieldSelectors"))]
    found = {f.get("field"): f for f in fields}
    if len(found) != len(fields) or set(found) != set(_DATA_EVENTS_FIELDS) | {"eventName", "resources.ARN"}:
        return False
    for name, (operator, values) in _DATA_EVENTS_FIELDS.items():
        if set(found[name]) != {"field", operator} or [str(v) for v in found[name][operator] or []] != values:
            return False
    names, buckets = found["eventName"], found["resources.ARN"]
    if set(names) != {"field", "equals"} or not names["equals"] or not set(names["equals"]) <= _S3_WRITES:
        return False
    if set(buckets) != {"field", "startsWith"} or not buckets["startsWith"]:
        return False
    return all(isinstance(b, str) and b.startswith("arn:aws:s3:::") and b.endswith("/") and b.count("/") == 1
               for b in buckets["startsWith"])


def narrowing(record):
    name = record.deepget("eventName")
    rp = record.deepget("requestParameters") or {}
    if name == "UpdateTrail":
        return [phrase for field, phrase in _UPDATE_TRAIL if rp.get(field) in _OFF]
    if name == "PutEventSelectors":
        return [] if _owlwatch_data_events(rp) else _selectors(rp)
    return []


def _canonical(value):
    import json
    return json.dumps(value, sort_keys=True, default=str) if value not in (None, [], {}) else ""


def _before(record):
    eid = _call_key(record)
    if eid and eid in _before_of:
        return _before_of[eid]
    name, rp, said = record.deepget("eventName"), record.deepget("requestParameters") or {}, {}
    trail = str(target(record) or "")
    name_only = trail.rsplit(":trail/", 1)[-1]
    arn = trail if ":trail/" in trail else (f"arn:aws:cloudtrail:{record.deepget('awsRegion')}:"
                                            f"{record.deepget('recipientAccountId')}:trail/{trail}" if trail else "")
    keys = [k for k in (arn, name_only) if k and k != trail]
    if name == "UpdateTrail":
        calls = earlier_calls(record, ["UpdateTrail", "CreateTrail"], limit=5, same_region=True, also_keys=keys)
        for field, label in _REDIRECT:
            if not (isinstance(rp.get(field), str) and rp[field]):
                continue
            for call in calls:
                earlier = call.deepget("requestParameters") or {}
                if field in earlier or call.deepget("eventName") == "CreateTrail":
                    was = earlier.get(field)
                    said[f"{label} {_short(rp[field])}"] = "already so" if was == rp[field] else \
                        f"was {_short(was)}" if was else "was none"
                    break
        for field, phrase in _UPDATE_TRAIL:
            if rp.get(field) not in _OFF:
                continue
            for call in calls:
                earlier = call.deepget("requestParameters") or {}
                if field in earlier or call.deepget("eventName") == "CreateTrail":
                    value = earlier.get(field, _CREATED_WITH[field])
                    said[phrase] = "already so" if value in _OFF else f"was {_WAS[field]}"
                    break
    elif name == "PutEventSelectors":
        calls = earlier_calls(record, ["PutEventSelectors"], limit=1, same_region=True, also_keys=keys)
        if calls:
            before = calls[0].deepget("requestParameters") or {}
            earlier = _selectors(before)
            same = all(_canonical(before.get(k)) == _canonical(rp.get(k)) for k in ("eventSelectors", "advancedEventSelectors"))
            said = {phrase: "already so" if same else
                    f"changed; before: {'; '.join(earlier) if earlier else 'every management change'}" for phrase in _selectors(rp)}
    _before_of.clear()
    if eid:
        _before_of[eid] = said
    return said


def redirected(record):
    if record.deepget("eventName") != "UpdateTrail":
        return []
    rp = record.deepget("requestParameters") or {}
    said = [f"{phrase} {_short(rp[field])}" for field, phrase in _REDIRECT if isinstance(rp.get(field), str) and rp[field]]
    if rp.get("cloudWatchLogsLogGroupArn") == "":
        said.append("logs no longer sent to CloudWatch Logs")
    return said


def _short(value):
    text = str(value)
    if ":log-group:" in text:
        return text.split(":log-group:", 1)[1].removesuffix(":*")[:80]
    if text.startswith("arn:") and ":role/" in text:
        return text.rsplit("/", 1)[-1][:80]
    return (text.rsplit(":", 1)[-1] if text.startswith("arn:") else text)[:80]


def _policy(record):
    rp = record.deepget("requestParameters") or {}
    document = rp.get("bucketPolicy") if isinstance(rp, dict) else None
    if isinstance(document, str):
        try:
            import json
            document = json.loads(document)
        except ValueError:
            document = None
    return document if isinstance(document, dict) else {}


def _statements(policy):
    found = policy.get("Statement")
    found = [found] if isinstance(found, dict) else found if isinstance(found, list) else []
    return [s for s in found if isinstance(s, dict)]


def _names(value):
    return [str(v).lower() for v in ([value] if isinstance(value, str) else value if isinstance(value, list) else [])]


def _services(statement):
    principal = statement.get("Principal")
    return _names(principal.get("Service")) if isinstance(principal, dict) else []


def _trail_allowed(policy):
    return any(s.get("Effect") == "Allow" and _TRAIL_SERVICE in _services(s) for s in _statements(policy))


def _writes(statement):
    import fnmatch
    if "NotAction" in statement:
        return not any(fnmatch.fnmatchcase(_PUT, a) for a in _names(statement.get("NotAction")))
    return any(fnmatch.fnmatchcase(_PUT, a) for a in _names(statement.get("Action")))


def _everyone(statement):
    principal = statement.get("Principal")
    if principal == "*":
        return True
    return isinstance(principal, dict) and "*" in [str(p) for p in ([principal.get("AWS")] if isinstance(principal.get("AWS"), str) else principal.get("AWS") or [])]


def _logs_resource(policy):
    return any("/awslogs/" in r for s in _statements(policy) for r in _names(s.get("Resource")))


_refused_of = {}


def refuses_trail(record):
    eid = _call_key(record)
    if eid and eid in _refused_of:
        return _refused_of[eid]
    why = _refuses(record)
    _refused_of.clear()
    if eid:
        _refused_of[eid] = why
    return why


def _refuses(record):
    name = record.deepget("eventName")
    if name not in ("PutBucketPolicy", "DeleteBucketPolicy") or record.deepget("errorCode"):
        return None
    policy = _policy(record) if name == "PutBucketPolicy" else {}
    earlier = earlier_calls(record, ["PutBucketPolicy"], limit=1)
    before = _policy(earlier[0]) if earlier else {}
    trails = _trail_allowed(before) or _trail_allowed(policy) or _logs_resource(policy) or _logs_resource(before)
    if not trails:
        return None
    for statement in _statements(policy):
        if statement.get("Effect") != "Deny" or statement.get("Condition") or not _writes(statement):
            continue
        if _TRAIL_SERVICE in _services(statement):
            return "refuses CloudTrail's writes"
        if _everyone(statement):
            return "refuses every write, CloudTrail's too"
    if _trail_allowed(before) and not _trail_allowed(policy):
        return "no longer lets CloudTrail write" if name == "PutBucketPolicy" else "lost the policy that let CloudTrail write"
    return None


def detect(record):
    if record.deepget("eventName") in _DISABLING:
        return True
    if record.deepget("eventName") in ("PutBucketPolicy", "DeleteBucketPolicy"):
        return refuses_trail(record) is not None
    if narrowing(record):
        return True
    moved = redirected(record)
    if not moved:
        return False
    before = _before(record)
    return not all(before.get(phrase) == "already so" for phrase in moved)


def severity(record):
    if record.deepget("eventName") in _DISABLING:
        return DEFAULT_SEVERITY
    narrowed = narrowing(record)
    if any(phrase in _CRITICAL_SETTINGS for phrase in narrowed):
        return DEFAULT_SEVERITY
    rp = record.deepget("requestParameters") or {}
    if (record.deepget("eventName") == "UpdateTrail" and not narrowed
            and not any(isinstance(rp.get(f), str) and rp[f] for f in _STRONG_REDIRECT)):
        return "medium"
    return "high"


def target(record):
    return (record.deepget("requestParameters.name") or record.deepget("requestParameters.trailName")
            or record.deepget("requestParameters.bucketName"))


def title(record):
    if record.deepget("eventName") in ("PutBucketPolicy", "DeleteBucketPolicy"):
        why = refuses_trail(record) or "changed"
        return f"Bucket {target(record) or '?'} {why}: a trail's logs can't be kept there ({record.deepget('eventName')})"
    trail = target(record) or "a trail"
    narrowed, moved = narrowing(record), redirected(record)
    if narrowed or moved:
        before = _before(record)
        words = [f"{phrase} ({before[phrase]})" if phrase in before else phrase for phrase in narrowed + moved]
        changed = any(str(before.get(phrase, "")).startswith("was") for phrase in moved)
        what = "set to record less" if narrowed else "changed where its logs go" if changed else "named where its logs go"
        return f"CloudTrail trail {trail} {what}: {'; '.join(words)} ({record.deepget('eventName')})"
    return f"CloudTrail control change: {record.deepget('eventName')} on {trail}"


FRAMEWORKS = {"soc2": ["CC7.1", "CC7.2"], "pci": ["10.2.1.6", "10.3.2", "10.4.1", "10.7.1", "10.7.2"], "cis_aws": ["3.1", "3.2", "3.5", "4.5"]}
MITRE_ATTACK = ["T1685.002"]
