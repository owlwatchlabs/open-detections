# Open detections

41 of the AWS detections Owlwatch runs, as plain Python you can read, test and run yourself. Each rule
looks at one CloudTrail event and says three things: whether it should raise an alert, how serious it is, and what the
alert is called.

They are exported from Owlwatch's detection library at v0.83.0 (`EXPORTED_FROM` names the commit). Every
line of a rule is the library's own line, unchanged. Comments, docstrings and the parts only Owlwatch's engine uses
are left out, and each file gets a short header of its own. Nothing here is edited by hand.

## What's here

- `detections/<id>.py`: the rule.
- `detections/<id>.yml`: what the rule notices, what to check when it fires, what it can't see, the events it reads,
  and its ATT&CK technique and controls.
- `samples/<id>.json`: a CloudTrail log file for each rule, with events it alerts on and events it stays quiet on.
  They're the library's own test cases, completed to the shape AWS documents. Account ids, addresses, names and keys
  are AWS's documentation examples.
- `tests/expected/<id>.jsonl`: the lines run.py prints for each sample, which the tests compare.
- `run.py`: a small runner for your own logs.

Techniques are MITRE ATT&CK v19 ids, so a few differ from older lists: T1685.002, for example, was T1562.008.

## Try it

No AWS account needed: each sample is a CloudTrail log file, in the shape AWS delivers it.

    python3 run.py --only access_key_created samples/access_key_created.json

It prints one line per alert:

    {"detection": "access_key_created", "severity": "high", "title": "Access key created for example-user-1", "time": "2026-09-22T03:00:00Z", "who": "arn:aws:iam::111122223333:user/example-user", "call": "iam:CreateAccessKey", "account": "111122223333", "region": "us-east-1", "from": "198.51.100.23", "resource": "example-user-1", "eventID": "00000000-0000-4000-8000-a00000000000"}

The file also holds events the rule stays quiet on, so there are fewer lines than events. Without `--only`, every
rule reads the file, and another rule may alert on some of its events too.

What each key says, and where it comes from in the event:

- `detection`: the rule that alerted, in `detections/<id>.py`.
- `severity`: low, medium, high or critical.
- `title`: what the alert is called.
- `time`: `eventTime`.
- `who`: `userIdentity.arn`. With no ARN, the identity's type and `principalId`, or the AWS service that made the
  call.
- `call`: the service and `eventName`, as in `iam:CreateAccessKey`.
- `account`: `recipientAccountId`, the account the call was made in.
- `region`: `awsRegion`.
- `from`: `sourceIPAddress`: an address, or the name of the AWS service that made the call.
- `resource`: what the call acted on, as the event names it: a name or an ARN.
- `error`: `errorCode`, when AWS refused the call or it failed.
- `eventID`: `eventID`, to find the event in CloudTrail.

A key with nothing to say is left out.

A call AWS refused still alerts, as Owlwatch does: its title starts "BLOCKED attempt: " and its severity is one
level lower. A call that failed for another reason starts "FAILED attempt: " and is low.

## Run them on your logs

Python 3.12, standard library only: nothing to install.

    python3 run.py logs/                 # CloudTrail's .json.gz files, as S3 delivers them (for example after aws s3 sync)
    python3 run.py events.jsonl          # one event per line
    aws cloudtrail lookup-events --output json | python3 run.py -

Each alert is one JSON line, as in Try it above. To check the rules against their samples:

    python3 -m unittest

## What a rule alone doesn't do

These are rules, not a monitoring service. Run on their own, they:

- read one event at a time, so nothing here needs several events, a baseline of what's usual, or earlier history;
- don't group repeats: a script that makes 500 such calls gives 500 alerts;
- have no allowlists or tuning: an application that does this on purpose alerts every time;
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
v0.83.0, line for line, not a lighter edition. What Owlwatch adds around them is described at
https://getowlwatch.com/detection.

## Issues

See CONTRIBUTING.md.

## Licence

Apache-2.0. See LICENSE and NOTICE.
