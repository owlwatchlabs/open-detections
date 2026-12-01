<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/banner-dark.svg">
  <img src="docs/banner-light.svg" width="1280" alt="Owlwatch Open detections: 41 AWS CloudTrail rules">
</picture>

# Open detections

41 of the AWS detections Owlwatch runs, as plain Python you can read, test and run yourself. Each rule
looks at one CloudTrail event and says three things: whether it should raise an alert, how serious it is, and what the
alert is called.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/report-dark.png">
  <img src="docs/report-light.png" width="1100" alt="The results page for the test events: alerts by severity, with filters. Each card names the rule, who, from where and the outcome.">
</picture>

The page `python3 run.py --html report.html samples/` writes from this repository's test events. Its account ids,
addresses, names and keys are AWS's documentation examples.

They are exported from Owlwatch's detection library at v0.89.0 (`EXPORTED_FROM` names the commit). Every
line of a rule is the library's own line, unchanged. Comments, docstrings and the parts only Owlwatch's engine uses
are left out, and each file gets a short header of its own. Nothing here is edited by hand.

## What's here

- `detections/<id>.py`: the rule.
- `detections/<id>.yml`: what the rule notices, what to check when it fires, what it can't see, the events it reads,
  and its ATT&CK technique and controls.
- `samples/<id>.json`: each rule's test events, a CloudTrail log file with events it alerts on and events it stays
  quiet on.
  They're the library's own test cases, completed to the shape AWS documents. Account ids, addresses, names and keys
  are AWS's documentation examples.
- `tests/expected/<id>.jsonl`: the lines run.py prints for each file in `samples/`, which the tests compare.
- `run.py`: a small runner for your own logs.
- `sigma/<id>.yml`: 32 of the rules as Sigma rules, for other SIEMs (As Sigma, for your SIEM).
- `docs/`: the banner and the report picture, light and dark.
- `attack-layer.json`: the rules' ATT&CK techniques, as a layer for the ATT&CK Navigator.

Techniques are MITRE ATT&CK v19 ids, so a few differ from older lists: T1685.002, for example, was T1562.008. To see them on the
ATT&CK matrix, open the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose Open Existing
Layer, then Upload from local, and pick `attack-layer.json`. When it offers to upgrade the layer to a newer ATT&CK,
choose No to see it with the ids the rules name. The darker a technique, the more rules name it. Point at a technique
to see which rules name it.

## The detections

All 41, by what the attacker is after, most severe first. Under Files, "rule" opens the Python (the name
does too) and "details" its .yml: what to check when it fires, what it can't see, the events it reads, its technique
and controls. "test events" opens the CloudTrail file the rule is tested on, with events it alerts on and events it
stays quiet on. "Sigma" opens the same rule as a Sigma rule, where it can be one (see As Sigma, for your SIEM). A
range means the rule's severity() picks one per event.

### Get in (5)

| Detection | Severity | What it notices | Files |
| --- | --- | --- | --- |
| [Role open to any GitHub repository](detections/github_oidc_trust_without_subject.py) | Critical | A role is made or re-trusted so that GitHub Actions can assume it without the subject held to one owner, so any GitHub user's workflow can. | [rule](detections/github_oidc_trust_without_subject.py) · [details](detections/github_oidc_trust_without_subject.yml) · [test events](samples/github_oidc_trust_without_subject.json) |
| [MFA device removed](detections/mfa_device_removed.py) | High to critical | An IAM user's MFA device, or the root user's, is turned off. | [rule](detections/mfa_device_removed.py) · [details](detections/mfa_device_removed.yml) · [test events](samples/mfa_device_removed.json) · [Sigma](sigma/mfa_device_removed.yml) |
| [Console sign-in without MFA](detections/console_login_without_mfa.py) | High | An IAM user or the root user signs in to the AWS console and no second factor was used. | [rule](detections/console_login_without_mfa.py) · [details](detections/console_login_without_mfa.yml) · [test events](samples/console_login_without_mfa.json) · [Sigma](sigma/console_login_without_mfa.yml) |
| [Weak password policy](detections/password_policy_weakened.py) | Medium to high | The password policy for IAM users is deleted, or set shorter or simpler than the usual floor. | [rule](detections/password_policy_weakened.py) · [details](detections/password_policy_weakened.yml) · [test events](samples/password_policy_weakened.json) · [Sigma](sigma/password_policy_weakened.yml) |
| [Lambda function reachable from the internet](detections/lambda_url_public.py) | Medium | A Lambda function gets a public URL that anyone can call without signing in. | [rule](detections/lambda_url_public.py) · [details](detections/lambda_url_public.yml) · [test events](samples/lambda_url_public.json) · [Sigma](sigma/lambda_url_public.yml) |

### Stay in (4)

| Detection | Severity | What it notices | Files |
| --- | --- | --- | --- |
| [Account's contacts changed or account closed](detections/account_contact_changed.py) | Medium to critical | The root user's email is changed, the security, billing or operations contact is set or removed, the account's contact details are changed, or an account is closed. | [rule](detections/account_contact_changed.py) · [details](detections/account_contact_changed.yml) · [test events](samples/account_contact_changed.json) · [Sigma](sigma/account_contact_changed.yml) |
| [New access key](detections/access_key_created.py) | High | A long-lived access key is created for a user. | [rule](detections/access_key_created.py) · [details](detections/access_key_created.yml) · [test events](samples/access_key_created.json) · [Sigma](sigma/access_key_created.yml) |
| [New long-lived credentials](detections/additional_credentials_created.py) | High | An access key or a server key pair is created or imported. | [rule](detections/additional_credentials_created.py) · [details](detections/additional_credentials_created.yml) · [test events](samples/additional_credentials_created.json) · [Sigma](sigma/additional_credentials_created.yml) |
| [Function opened to outside callers](detections/lambda_public_invoke_granted.py) | Medium to high | Permission to run a Lambda function is given to anyone, to another account or to an AWS service. | [rule](detections/lambda_public_invoke_granted.py) · [details](detections/lambda_public_invoke_granted.yml) · [test events](samples/lambda_public_invoke_granted.json) |

### Gain power (1)

| Detection | Severity | What it notices | Files |
| --- | --- | --- | --- |
| [Root user used](detections/root_account_used.py) | High | The root user of an account signs in or makes a change. | [rule](detections/root_account_used.py) · [details](detections/root_account_used.yml) · [test events](samples/root_account_used.json) · [Sigma](sigma/root_account_used.yml) |

### Run commands (3)

| Detection | Severity | What it notices | Files |
| --- | --- | --- | --- |
| [Command sent to a server](detections/ssm_command_sent.py) | High | A command is run on a server through Systems Manager, with no SSH. | [rule](detections/ssm_command_sent.py) · [details](detections/ssm_command_sent.yml) · [test events](samples/ssm_command_sent.json) · [Sigma](sigma/ssm_command_sent.yml) |
| [Startup script changed on a server](detections/ec2_userdata_modified.py) | High | The script a server runs when it starts is replaced. | [rule](detections/ec2_userdata_modified.py) · [details](detections/ec2_userdata_modified.yml) · [test events](samples/ec2_userdata_modified.json) · [Sigma](sigma/ec2_userdata_modified.yml) |
| [Command run inside a container](detections/ecs_command_in_container.py) | Medium | Someone opens a shell or runs a command inside a running ECS container (ECS Exec). | [rule](detections/ecs_command_in_container.py) · [details](detections/ecs_command_in_container.yml) · [test events](samples/ecs_command_in_container.json) · [Sigma](sigma/ecs_command_in_container.yml) |

### Move inside (1)

| Detection | Severity | What it notices | Files |
| --- | --- | --- | --- |
| [Temporary SSH key pushed to a server](detections/ec2_instance_connect.py) | Medium to high | A 60-second SSH key is sent to a server or to its serial console. | [rule](detections/ec2_instance_connect.py) · [details](detections/ec2_instance_connect.yml) · [test events](samples/ec2_instance_connect.json) · [Sigma](sigma/ec2_instance_connect.yml) |

### Hide (10)

| Detection | Severity | What it notices | Files |
| --- | --- | --- | --- |
| [Address added to GuardDuty's trusted list](detections/guardduty_ip_whitelisted.py) | Critical | A trusted IP list or a threat list is created or changed, which can make GuardDuty ignore an attacker's addresses. | [rule](detections/guardduty_ip_whitelisted.py) · [details](detections/guardduty_ip_whitelisted.yml) · [test events](samples/guardduty_ip_whitelisted.json) · [Sigma](sigma/guardduty_ip_whitelisted.yml) |
| [GuardDuty or Config turned off](detections/guardduty_or_config_disabled.py) | Critical | GuardDuty or AWS Config is stopped, deleted or disconnected from its accounts. | [rule](detections/guardduty_or_config_disabled.py) · [details](detections/guardduty_or_config_disabled.yml) · [test events](samples/guardduty_or_config_disabled.json) · [Sigma](sigma/guardduty_or_config_disabled.yml) |
| [Organization service cut off](detections/organization_services_cut_off.py) | Critical | An AWS service is cut off from acting across the organization, or the account that ran it for the organization is removed as its delegated administrator. | [rule](detections/organization_services_cut_off.py) · [details](detections/organization_services_cut_off.yml) · [test events](samples/organization_services_cut_off.json) · [Sigma](sigma/organization_services_cut_off.yml) |
| [Organization changed](detections/organization_changed.py) | High to critical | An account leaves, is removed, invited or created, or an organization policy is deleted, detached, edited or switched off. | [rule](detections/organization_changed.py) · [details](detections/organization_changed.yml) · [test events](samples/organization_changed.json) · [Sigma](sigma/organization_changed.yml) |
| [Security service turned off](detections/security_service_disabled.py) | High to critical | Security Hub, Macie, Inspector, IAM Access Analyzer or Detective is turned off, paused or emptied. | [rule](detections/security_service_disabled.py) · [details](detections/security_service_disabled.yml) · [test events](samples/security_service_disabled.json) · [Sigma](sigma/security_service_disabled.yml) |
| [CloudTrail stopped or changed](detections/cloudtrail_disabled.py) | Medium to critical | A trail is stopped, deleted, narrowed or sent somewhere else, or its bucket stops letting it write. | [rule](detections/cloudtrail_disabled.py) · [details](detections/cloudtrail_disabled.yml) · [test events](samples/cloudtrail_disabled.json) |
| [Alarm, flow log or Config rule deleted](detections/detective_control_disabled.py) | High | A CloudWatch alarm, a VPC flow log or a Config rule is deleted or disabled. | [rule](detections/detective_control_disabled.py) · [details](detections/detective_control_disabled.yml) · [test events](samples/detective_control_disabled.json) · [Sigma](sigma/detective_control_disabled.yml) |
| [Security findings hidden](detections/findings_suppressed.py) | High | A GuardDuty filter is set to archive findings, a Security Hub rule is set to suppress them, or findings are archived or suppressed by hand. | [rule](detections/findings_suppressed.py) · [details](detections/findings_suppressed.yml) · [test events](samples/findings_suppressed.json) |
| [Cost alerts removed](detections/cost_alerting_disabled.py) | Medium | A budget, a budget's alert or its recipient is deleted, or a cost anomaly monitor or its alert is deleted. | [rule](detections/cost_alerting_disabled.py) · [details](detections/cost_alerting_disabled.yml) · [test events](samples/cost_alerting_disabled.json) · [Sigma](sigma/cost_alerting_disabled.yml) |
| [Lightsail servers created](detections/lightsail_compute_created.py) | Medium | Lightsail instances or a Lightsail container service are created: servers outside EC2, in their own console, on the same bill. | [rule](detections/lightsail_compute_created.py) · [details](detections/lightsail_compute_created.yml) · [test events](samples/lightsail_compute_created.json) · [Sigma](sigma/lightsail_compute_created.yml) |

### Expose or take data (10)

| Detection | Severity | What it notices | Files |
| --- | --- | --- | --- |
| [Database snapshot shared outside](detections/rds_snapshot_shared.py) | High to critical | A database snapshot is made public or shared with another account. | [rule](detections/rds_snapshot_shared.py) · [details](detections/rds_snapshot_shared.yml) · [test events](samples/rds_snapshot_shared.json) · [Sigma](sigma/rds_snapshot_shared.yml) |
| [Disk snapshot shared outside](detections/ebs_snapshot_shared.py) | High to critical | A disk snapshot is made public or shared with another account. | [rule](detections/ebs_snapshot_shared.py) · [details](detections/ebs_snapshot_shared.yml) · [test events](samples/ebs_snapshot_shared.json) |
| [S3 Block Public Access loosened for the account](detections/s3_account_public_access_block_loosened.py) | High to critical | The account-wide S3 Block Public Access, which keeps every bucket private, has a setting turned off or is removed. | [rule](detections/s3_account_public_access_block_loosened.py) · [details](detections/s3_account_public_access_block_loosened.yml) · [test events](samples/s3_account_public_access_block_loosened.json) · [Sigma](sigma/s3_account_public_access_block_loosened.yml) |
| [Resource opened to anyone](detections/resource_policy_made_public.py) | Medium to critical | A topic, queue, secret, container repository or KMS key gets a policy that lets anyone in, with no condition. | [rule](detections/resource_policy_made_public.py) · [details](detections/resource_policy_made_public.yml) · [test events](samples/resource_policy_made_public.json) |
| [Bucket made public](detections/s3_bucket_made_public.py) | High | A change can expose a bucket: a public policy or access list, or the public access block removed. | [rule](detections/s3_bucket_made_public.py) · [details](detections/s3_bucket_made_public.yml) · [test events](samples/s3_bucket_made_public.json) |
| [Data set to copy to another account](detections/data_replicated_out.py) | High | An S3 bucket is given a replication rule, a Redshift snapshot is shared with another account, or a DynamoDB table is exported to another account's bucket. | [rule](detections/data_replicated_out.py) · [details](detections/data_replicated_out.yml) · [test events](samples/data_replicated_out.json) |
| [Block on public images or snapshots turned off](detections/ec2_block_public_access_disabled.py) | Medium to high | The account-wide block that stops machine images or disk snapshots from being made public is turned off. | [rule](detections/ec2_block_public_access_disabled.py) · [details](detections/ec2_block_public_access_disabled.yml) · [test events](samples/ec2_block_public_access_disabled.json) · [Sigma](sigma/ec2_block_public_access_disabled.yml) |
| [Database opened or its password replaced](detections/database_exposed.py) | Medium to high | A database is made reachable from the internet, its master password is replaced, its deletion protection is turned off, or it is deleted with no final snapshot. | [rule](detections/database_exposed.py) · [details](detections/database_exposed.yml) · [test events](samples/database_exposed.json) · [Sigma](sigma/database_exposed.yml) |
| [Network traffic copied](detections/traffic_mirroring_started.py) | Medium to high | Traffic mirroring is set up: a server's network traffic copied to a target, or a target made to receive it. | [rule](detections/traffic_mirroring_started.py) · [details](detections/traffic_mirroring_started.yml) · [test events](samples/traffic_mirroring_started.json) · [Sigma](sigma/traffic_mirroring_started.yml) |
| [Disk encryption by default turned off](detections/ebs_default_encryption_disabled.py) | Medium | New disks in a region stop being encrypted by default, or the default encryption key is changed. | [rule](detections/ebs_default_encryption_disabled.py) · [details](detections/ebs_default_encryption_disabled.yml) · [test events](samples/ebs_default_encryption_disabled.json) · [Sigma](sigma/ebs_default_encryption_disabled.yml) |

### Destroy or lock out (7)

| Detection | Severity | What it notices | Files |
| --- | --- | --- | --- |
| [Objects encrypted with the writer's own key](detections/sse_c_objects_written.py) | Critical | An object is written, copied or uploaded encrypted with a key the writer provides (SSE-C), as in the Codefinger ransom, where only the attacker holds the key. | [rule](detections/sse_c_objects_written.py) · [details](detections/sse_c_objects_written.yml) · [test events](samples/sse_c_objects_written.json) · [Sigma](sigma/sse_c_objects_written.yml) |
| [Domain transfer unlocked](detections/domain_transfer_unlocked.py) | High to critical | A domain registered with Route 53 has its transfer lock turned off, its transfer code read, or is offered to another AWS account. | [rule](detections/domain_transfer_unlocked.py) · [details](detections/domain_transfer_unlocked.yml) · [test events](samples/domain_transfer_unlocked.json) · [Sigma](sigma/domain_transfer_unlocked.yml) |
| [Encryption key disabled or scheduled for deletion](detections/kms_key_scheduled_deletion.py) | High to critical | A KMS key is disabled or set to be deleted, which can make data unreadable. | [rule](detections/kms_key_scheduled_deletion.py) · [details](detections/kms_key_scheduled_deletion.yml) · [test events](samples/kms_key_scheduled_deletion.json) · [Sigma](sigma/kms_key_scheduled_deletion.yml) |
| [User or role deleted](detections/iam_entity_deleted.py) | High | A user or role is deleted, which can lock out the people responding. | [rule](detections/iam_entity_deleted.py) · [details](detections/iam_entity_deleted.yml) · [test events](samples/iam_entity_deleted.json) · [Sigma](sigma/iam_entity_deleted.yml) |
| [Account set up to send email or texts](detections/email_sms_abuse.py) | Medium to high | SES is asked for production access, given a sending address or domain, or has sending turned back on; or SNS's text message settings are changed, or a phone number is added to its text sandbox. | [rule](detections/email_sms_abuse.py) · [details](detections/email_sms_abuse.yml) · [test events](samples/email_sms_abuse.json) · [Sigma](sigma/email_sms_abuse.yml) |
| [Instances with accelerators launched](detections/gpu_instances_launched.py) | Medium to high | Instances with GPUs, machine-learning chips or FPGAs are launched, or set up to be launched in a template, an Auto Scaling group or a fleet. | [rule](detections/gpu_instances_launched.py) · [details](detections/gpu_instances_launched.yml) · [test events](samples/gpu_instances_launched.json) |
| [Region turned on or quota raised](detections/quota_and_region_expansion.py) | Low to high | A region is turned on for an account, or a quota is raised: GPU and other accelerator instances weigh most, then other instances, then any other quota. | [rule](detections/quota_and_region_expansion.py) · [details](detections/quota_and_region_expansion.yml) · [test events](samples/quota_and_region_expansion.json) · [Sigma](sigma/quota_and_region_expansion.yml) |

## Try it

No AWS account needed: each file in `samples/` is a CloudTrail log file, in the shape AWS delivers it.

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

Python 3.12, standard library only: nothing to install. run.py reads CloudTrail's log files (`.json` or `.json.gz`,
a folder read whole), the output of `aws cloudtrail lookup-events`, or one event per line (`.jsonl`). It prints one
JSON line per alert, as in Try it above, so `python3 run.py logs/ > alerts.jsonl` saves them as JSON Lines, for `jq`
or to import into a SIEM.

With `--html report.html`, it also writes the alerts as one page you can open in a browser, filter and print.
Nothing in it is loaded from the internet. Alerts that differ only in time and event id share a card there, which
lists each one.

### The test events, with no AWS account

    python3 run.py samples/
    python3 run.py --html report.html samples/

To check the rules against their test events:

    python3 -m unittest

### One account's event history

CloudTrail's event history keeps the last 90 days of an account's management events, in each region, with no trail
needed. You choose how many to read:

    aws cloudtrail lookup-events --region us-east-1 \
        --start-time 2026-11-01T00:00:00Z --end-time 2026-11-08T00:00:00Z \
        --lookup-attributes AttributeKey=ReadOnly,AttributeValue=false \
        --max-items 5000 --output json | python3 run.py -

Set your own dates: event history keeps the last 90 days.

- `--max-items` caps the total. Events come newest first, so these are the newest 5,000 in the window. They come 50
  to a call, and AWS allows two calls a second per account and region, so 5,000 take 50 to 90 seconds.
- `ReadOnly=false` keeps only changes. Most events are reads: in one region of our test account, 4,958 of the newest
  5,000 were. Almost every rule here looks at changes.
- Two can miss events with the filter, so run them once without it: `root_account_used` sees the root user's
  changes but not its reads, and AWS doesn't document whether `RetrieveDomainAuthCode` (`domain_transfer_unlocked`)
  is recorded as a read.
- lookup-events takes one key per call. The others narrow the same way: `EventSource` (such as
  `iam.amazonaws.com`), `EventName`, `Username` and a few more.
- Event history is per region, and the calls to IAM and other global services are in us-east-1's. To read every
  region the account has turned on, one file each. At most a minute or two for each region:

      mkdir events
      for region in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
          aws cloudtrail lookup-events --region "$region" --start-time 2026-11-01T00:00:00Z \
              --lookup-attributes AttributeKey=ReadOnly,AttributeValue=false \
              --max-items 5000 --output json > "events/$region.json"
      done
      python3 run.py events/

- Event history has no data events. `sse_c_objects_written` reads S3's, so it alerts only on files from a trail that
  records them.

### An organization trail's files in S3

An organization trail delivers each account's events to its bucket by account, region and day:

    s3://<bucket>/<prefix, if one is set>/AWSLogs/<organization id>/<account id>/CloudTrail/<region>/<YYYY>/<MM>/<DD>/

Beside `CloudTrail/` is `CloudTrail-Digest/`, the trail's integrity files, not events: keep `CloudTrail/` in every
prefix you copy.

A busy organization writes a lot of them, so measure before you copy:

    aws s3 ls --recursive --summarize --human-readable \
        s3://amzn-s3-demo-bucket/AWSLogs/o-exampleorgid/111122223333/CloudTrail/us-east-1/2026/11/ | tail -2

It prints the number of files and their total size. In one quiet account of our test organization, a month of one
region was 12,500 files and 250 MiB. A busy account writes many times that, so measure yours.

Then copy the narrowest prefix that holds what you want, here one account, region and day:

    aws s3 sync s3://amzn-s3-demo-bucket/AWSLogs/o-exampleorgid/111122223333/CloudTrail/us-east-1/2026/11/24/ \
        logs/111122223333/us-east-1/2026-11-24/
    python3 run.py logs/

In that account, one day of one region was about 400 files and 14,000 events. They copied to a laptop outside AWS
in about 12 seconds, and run.py read them in under a second.

`--exclude "*" --include "…"` picks among the files under a prefix, such as a few days of one region, but
`aws s3 sync` still lists every file under it first, so keep the prefix narrow.

Copying the files out of AWS is charged as data transfer. Reading them in the bucket's region has no transfer charge
(S3 still charges a little per request): run it in AWS CloudShell there (its home folder keeps 1 GB, so copy a little
at a time, and check `python3 --version`: run.py is tested on 3.12) or on an instance in that region.

### Any other source, one event per line

Anything that gives you CloudTrail events can be turned into one per line. For example, to keep one account's
events from the files you copied:

    find logs -name '*.json.gz' -exec gunzip -c {} + \
        | jq -c '.Records[] | select(.recipientAccountId == "111122223333")' > events.jsonl
    python3 run.py events.jsonl

### Some rules only, and how long it takes

    python3 run.py --only root_account_used --only cloudtrail_disabled logs/

On a laptop (Apple M5, one core), a million events take about 12 seconds with every rule, and about 4 with two:
reading them is most of the time. run.py reads a `.jsonl` file a line at a time and a log file whole, and keeps
nothing it has read, so it needs about 30 MB however much it reads. Standard input is read whole: save a large
download to a file first. `--html` keeps the alerts for the page, so a very large run makes a large page: 598,000
alerts took 1.5 GB of memory and wrote a 45 MiB page.

### As Sigma, for your SIEM

`sigma/` holds 32 of the rules as [Sigma](https://sigmahq.io/) rules too. Sigma's tools turn them into the
query language of many SIEMs:

    pip install sigma-cli
    sigma plugin install splunk
    sigma convert -t splunk --without-pipeline sigma/root_account_used.yml

`sigma plugin list` shows the other backends.

Each matches the same events as its Python rule. The export checks that on the rule's test events: the Sigma rule
must match the events the Python rule alerts on, and no others. Two things don't carry over. A Sigma rule has one
level, so it takes the rule's default severity, even where the Python rule picks one per event. And it doesn't lower
a call AWS refused to an attempt, as run.py does. They're marked experimental: they're tested on these test events,
not on every SIEM's conversion.

Two match the same events only in the shapes CloudTrail writes: `ec2_userdata_modified` and
`s3_account_public_access_block_loosened`. Each file's description names the one case where it would differ.

The other 9 can't be said in Sigma, which matches each field by itself:
- `cloudtrail_disabled`, `github_oidc_trust_without_subject`, `resource_policy_made_public` and
  `s3_bucket_made_public` read a policy that the event holds as a JSON string, and need two of its fields to be in
  the same statement;
- `data_replicated_out` and `lambda_public_invoke_granted` compare an account named in the request with the event's
  own account;
- `ebs_snapshot_shared` and `findings_suppressed` look for a value inside a list in the request (of grants, or of
  actions), and SIEMs don't all convert a match inside a list the same way;
- `gpu_instances_launched` looks for an instance type anywhere in the request.

### Skip what you expect

Some alerts will be things you've decided are fine, such as a patching role that sends commands every night. List
them in a JSON file you keep, each with its reason:

    {"allow": [
      {"detection": "ssm_command_sent",
       "who": "arn:aws:sts::111122223333:assumed-role/patching/*",
       "why": "Patch Manager runs SendCommand every night"}
    ]}

    python3 run.py --allow allow.json logs/

An entry names a rule, or `*` for all of them, and any of the alert's `who`, `call`, `account`, `region`, `from`
and `resource`. It skips an alert when every value it names matches, exactly or as a pattern with `*` and `?`.
Case counts. Every entry needs a `why`. run.py stops before it reads anything if an entry has a key it doesn't
know, has no `why`, or names nothing to match: a value made only of `*` and `?` doesn't count, since it matches
almost anything.

An allowed alert isn't printed, but it's still counted. Standard error ends with how many each entry allowed, and
the `--html` page says how many it left out. Two rules can't be allowed: `cloudtrail_disabled` and
`root_account_used`. Their files say so (`ALLOWLIST = False`), run.py refuses an entry that names them, and `*`
passes over them.

Keep each pattern as narrow as it can be: an entry that matches more than you meant hides real alerts.

## What a rule alone doesn't do

These are rules, not a monitoring service. Run on their own, they:

- read one event at a time, so nothing here needs several events, a baseline of what's usual, or earlier history;
- don't group repeats: a script that makes 500 such calls gives 500 alerts (the --html page shows them on one card,
  but they're still 500 alerts);
- don't know what's expected in your account: an application that does this on purpose alerts every time, until
  you list it in an allow file of your own, with its reason (Skip what you expect, above);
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
v0.89.0, line for line, not a lighter edition.

## Issues

See CONTRIBUTING.md.

## Licence

Apache-2.0. See LICENSE and NOTICE.
