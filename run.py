"""Run the rules on your own CloudTrail events, one JSON line per alert.

    python3 run.py logs/                 CloudTrail's .json.gz files, as S3 delivers them (a folder is read whole)
    python3 run.py events.jsonl          one event per line
    aws cloudtrail lookup-events --output json | python3 run.py -
    python3 run.py --only root_account_used logs/

It reads:
- a file of {"Records": [...]}, as CloudTrail writes to S3 (.json or .json.gz);
- lookup-events output, {"Events": [{"CloudTrailEvent": "..."}]};
- EventBridge events (their "detail");
- one event, a list of events, or one event per line.

Each alert names the detection, severity, title, event time and event id, plus "error" when AWS refused the call.
Python 3.12 standard library only.
"""
import argparse
import gzip
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from record import Record  # noqa: E402

SUFFIXES = (".json", ".jsonl", ".json.gz", ".jsonl.gz")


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


def read(source):
    if source == "-":
        yield from read_text(sys.stdin.read())
        return
    path = pathlib.Path(source)
    paths = sorted(p for p in path.rglob("*") if p.is_file() and p.name.endswith(SUFFIXES)) if path.is_dir() else [path]
    for p in paths:
        opener = gzip.open if p.name.endswith(".gz") else open
        with opener(p, "rt", encoding="utf-8") as handle:
            yield from read_text(handle.read())


def judge(rule, event):
    """The alert one rule raises on one event, or None."""
    names = getattr(rule, "EVENT_NAMES", None)
    if names is not None and event.get("eventName") not in names:
        return None
    record = Record(event)
    if not rule.detect(record):
        return None
    alert = {
        "detection": rule.ID,
        "severity": rule.severity(record) if hasattr(rule, "severity") else rule.DEFAULT_SEVERITY,
        "title": rule.title(record) if hasattr(rule, "title") else rule.ID,
        "eventTime": event.get("eventTime"),
        "eventID": event.get("eventID"),
    }
    if event.get("errorCode"):
        alert["error"] = event["errorCode"]
    return alert


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the open detections on CloudTrail events.")
    parser.add_argument("sources", nargs="+", help="files or folders of CloudTrail events, or - for standard input")
    parser.add_argument("--only", action="append", default=[], help="run only this detection (may be given again)")
    args = parser.parse_args(argv)
    rules = load_rules(only=args.only)
    failed = 0
    for source in args.sources:
        for event in read(source):
            for rule in rules:
                try:
                    alert = judge(rule, event)
                except Exception as error:               # one rule's failure doesn't stop the others
                    failed += 1
                    print(f"{rule.ID} failed on event {event.get('eventID')}: {type(error).__name__}", file=sys.stderr)
                    continue
                if alert:
                    print(json.dumps(alert, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
