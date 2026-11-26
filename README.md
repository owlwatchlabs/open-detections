# Open detections

41 of the AWS detections Owlwatch runs, as plain Python you can read, test and run yourself. Each rule
looks at one CloudTrail event and says three things: whether it should raise an alert, how serious it is, and what the
alert is called.

They are exported from Owlwatch's detection library at v0.79.0 (`EXPORTED_FROM` names the commit). Every
line of a rule is the library's own line, unchanged. Comments, docstrings and the parts only Owlwatch's engine uses
are left out, and each file gets a short header of its own. Nothing here is edited by hand.

## What's here

- `detections/<id>.py`: the rule.
- `detections/<id>.yml`: what the rule notices, what to check when it fires, what it can't see, the events it reads,
  and its ATT&CK technique and controls.
- `samples/<id>.json`: events the rule alerts on and events it stays quiet on, each with the expected result. They
  come from the library's own tests. Account ids, addresses, emails and keys are replaced with AWS's documentation
  examples.
- `run.py`: a small runner for your own logs.

Techniques are MITRE ATT&CK v19 ids, so a few differ from older lists: T1685.002, for example, was T1562.008.

## Run them on your logs

Python 3.12, standard library only: nothing to install.

    python3 run.py logs/                 # CloudTrail's .json.gz files, as S3 delivers them (for example after aws s3 sync)
    python3 run.py events.jsonl          # one event per line
    aws cloudtrail lookup-events --output json | python3 run.py -

Each alert is one JSON line: the detection, severity, title, event time and event id, plus `error` when AWS refused
the call. To check the rules against their samples:

    python3 -m unittest

## What a rule alone doesn't do

These are rules, not a monitoring service. Run on their own, they:

- read one event at a time, so nothing here needs several events, a baseline of what's usual, or earlier history;
- don't group repeats: a script that makes 500 such calls gives 500 alerts;
- have no allowlists or tuning: an application that does this on purpose alerts every time;
- alert on a call AWS refused as on one that succeeded (the `error` field shows which);
- don't say what a setting was before the change;
- don't respond, notify anyone, or keep the events;
- see only what your trail records. Some need data events, which no trail records by default: each rule's `needs`
  says so.

Each rule's `known_limits` lists what it can't see.

## How this relates to Owlwatch

Owlwatch is cloud detection and response (CDR) for AWS. Its library has 131 detections, these among them,
and it runs them inside an engine with parts of its own:
- it groups repeats into one incident;
- it learns what's usual for each identity;
- it keeps the events and reads what came before a change;
- it offers responses that a person approves.

Those parts, and the detections that depend on them, aren't here. The rules here are the ones Owlwatch runs at
v0.79.0, line for line, not a lighter edition. What Owlwatch adds around them is described at
https://getowlwatch.com/detection.

## Issues

See CONTRIBUTING.md.

## Licence

Apache-2.0. See LICENSE and NOTICE.
