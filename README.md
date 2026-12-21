# guardduty-auto-triage

[![ci](https://github.com/surajm2021/guardduty-auto-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/surajm2021/guardduty-auto-triage/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![Terraform](https://img.shields.io/badge/terraform-EventBridge%20%2B%20Lambda-7B42BC?logo=terraform&logoColor=white)
![Runtime deps](https://img.shields.io/badge/runtime%20deps-stdlib%20%2B%20boto3-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

**Turn Amazon GuardDuty findings into actionable Slack alerts, and contain the dangerous ones
automatically: isolate compromised EC2 instances, shut off leaked AWS credentials and close S3
buckets that were opened to the public, with dry-run as the default.**

GuardDuty is good at spotting threats and bad at telling the right person about them. Findings sit
in the console, the default email integration is noisy, and nothing happens at 3 a.m. when an
access key is used from an unknown country. `guardduty-auto-triage` is a small EventBridge-driven
Lambda function that reads every finding, decides who needs to hear about it, sends a clear Slack
message with a direct link to the finding, and, if you opt in, takes the first containment step
before a person has even opened the alert.

```text
🔴 High GuardDuty finding (8)
Credentials for instance role app-server used from external IP address.

Type       UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS
Resource   AccessKey: ASIA4EXAMPLE7QZN2K3L
Account    123456789012
Region     eu-west-1

Credentials created exclusively for an EC2 instance through instance role app-server
have been used from external IP address 198.51.100.23.

🛡 Dry run: would revoke sessions of role app-server issued before 2026-11-24T03:13:02Z
   (AWSRevokeOlderSessions policy)

Seen 3x, last update 2026-11-24T03:12:45Z | Open in GuardDuty
```

---

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [How a finding is triaged](#how-a-finding-is-triaged)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Suppression and routing](#suppression-and-routing)
- [Repeat findings](#repeat-findings)
- [Instance isolation](#instance-isolation)
- [Credential containment](#credential-containment)
- [Public bucket containment](#public-bucket-containment)
- [Jira tickets](#jira-tickets)
- [IAM permissions](#iam-permissions)
- [Terraform reference](#terraform-reference)
- [Testing end to end](#testing-end-to-end)
- [Observability](#observability)
- [Multi-region and multi-account](#multi-region-and-multi-account)
- [Project layout](#project-layout)
- [Development](#development)
- [Security considerations](#security-considerations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Readable Slack alerts** in Block Kit: severity band, finding title, type, resource, account,
  region, description, occurrence count and a deep link to the finding in the console.
- **Severity filtering** at two levels: the EventBridge rule only invokes the function at or above
  `min_severity`, and the function applies its own `MIN_SEVERITY`.
- **Suppression rules** for known-noisy finding types, by type, severity, account or instance tag.
- **Routing** to different Slack channels by severity, account or tag, with webhooks kept in SSM
  Parameter Store.
- **Deduplication** with DynamoDB: notify once, re-notify immediately on a severity increase, and
  otherwise send at most one reminder per window.
- **EC2 isolation** (opt-in): move a compromised instance into a quarantine security group, with
  the previous groups saved in a tag for easy rollback.
- **Credential containment** (opt-in): deactivate a leaked IAM user access key, or revoke every
  existing session of a role.
- **Public bucket containment** (opt-in): turn S3 Block Public Access back on for a bucket that
  GuardDuty reports as publicly exposed, keeping its previous settings in a tag, with an opt-out
  tag for buckets that are public on purpose.
- **Jira tickets** (opt-in) for High and Critical findings, linked from the Slack alert, so serious
  findings are tracked to closure instead of scrolling away.
- **Dry-run by default** for every containment action, so you can see exactly what it would do
  before letting it act.
- **Least-privilege Terraform**: IAM permissions are added only for the modes you enable.
- **No packaging step**: the function uses only the Python standard library and the boto3 that
  ships with the Lambda runtime.

## Architecture

```mermaid
flowchart LR
    GD["Amazon GuardDuty"] -->|"GuardDuty Finding<br/>severity >= min_severity"| EB["EventBridge rule"]
    EB --> L["Lambda<br/>triage.handler"]
    L -->|"webhook URL"| SSM["SSM Parameter Store<br/>SecureString"]
    L <-->|"seen before?"| DDB[("DynamoDB<br/>dedup table, TTL")]
    L -->|"Block Kit message"| SL["Slack channels<br/>default + routes"]
    L -.->|"isolation_mode = enforce"| EC2["EC2<br/>quarantine security group"]
    L -.->|"credential_mode = enforce"| IAM["IAM<br/>deactivate key /<br/>revoke role sessions"]
    L -.->|"s3_mode = enforce"| S3["S3<br/>Block Public Access<br/>on the bucket"]
    L -.->|"jira_base_url set"| JIRA["Jira Cloud<br/>new issue for<br/>High and Critical"]
    L --> CW["CloudWatch Logs<br/>structured JSON"]
```

Everything is created by the Terraform root module in [`infra/`](infra): the EventBridge rule and
target, the Lambda function (Python 3.12, 128 MB, 30-second timeout), its IAM role, its log group
and, optionally, the DynamoDB table.

## How a finding is triaged

```mermaid
flowchart TB
    E["EventBridge event"] --> P["Parse finding<br/>severity band, resource, console URL"]
    P --> S{"Matches a<br/>suppress rule?"}
    S -->|"yes"| LOG1["Log and stop<br/>(no alert, no containment)"]
    S -->|"no"| T{"severity >=<br/>MIN_SEVERITY?"}
    T -->|"no"| C
    T -->|"yes"| D{"Dedup table:<br/>new, escalated<br/>or reminder due?"}
    D -->|"duplicate"| LOG2["Log and stop<br/>(containment already ran)"]
    D -->|"notify"| C{"Containment<br/>applies?"}
    C -->|"Instance finding,<br/>high enough"| ISO["Isolate instance<br/>(dry-run or enforce)"]
    C -->|"AccessKey finding,<br/>high enough"| CRED["Contain credentials<br/>(dry-run or enforce)"]
    C -->|"S3Bucket exposure finding,<br/>high enough"| BKT["Block public access<br/>(dry-run or enforce)"]
    C -->|"no"| R
    ISO --> R["Pick route:<br/>first matching rule,<br/>else default webhook"]
    CRED --> R
    BKT --> R
    R --> JT{"New finding at or above<br/>JIRA_MIN_SEVERITY?"}
    JT -->|"yes"| JI["Open Jira issue"]
    JT -->|"no"| M
    JI --> M["Post Slack message<br/>with containment result<br/>and ticket link"]
```

Severity bands follow GuardDuty's own:

| Score | Band | Default behaviour |
|-------|------|-------------------|
| 9.0 - 10.0 | Critical | Alert; containment eligible |
| 7.0 - 8.9 | High | Alert; containment eligible |
| 4.0 - 6.9 | Medium | Alert |
| 1.0 - 3.9 | Low | Ignored (below `min_severity`) |

If containment fails (for example, the instance no longer exists), the Slack message still goes
out and says what failed.

## Quick start

Prerequisites: GuardDuty enabled in the region, Terraform 1.5+, and a Slack
[incoming webhook](https://api.slack.com/messaging/webhooks).

```bash
# 1. store the webhook once, encrypted
aws ssm put-parameter --name /security/slack-webhook --type SecureString \
  --value 'https://hooks.slack.com/services/T000/B000/XXXX'

# 2. deploy
git clone https://github.com/surajm2021/guardduty-auto-triage.git
cd guardduty-auto-triage/infra
cp terraform.tfvars.example terraform.tfvars   # edit to taste
terraform init
terraform apply

# 3. send a test finding (see "Testing end to end")
```

All three containment modes start in `dry-run`. Leave them there for a week or two, read what the
function says it would have done, then switch to `enforce` if you're comfortable.

## Configuration

The Terraform module sets these environment variables on the function. They can also be set by
hand when running the function another way.

| Variable | Default | Purpose |
|----------|---------|---------|
| `SLACK_WEBHOOK_PARAMETER` | | Name of an SSM SecureString holding the default Slack webhook URL (recommended) |
| `SLACK_WEBHOOK_URL` | | Webhook URL in plain text; handy for local testing |
| `MIN_SEVERITY` | `4.0` | Only notify at or above this score |
| `ISOLATION_MODE` | `dry-run` | `off`, `dry-run` or `enforce` for EC2 instance findings |
| `ISOLATION_MIN_SEVERITY` | `7.0` | Isolate only at or above this score |
| `CREDENTIAL_MODE` | `dry-run` | `off`, `dry-run` or `enforce` for access key findings |
| `CREDENTIAL_MIN_SEVERITY` | `7.0` | Contain credentials only at or above this score |
| `S3_MODE` | `dry-run` | `off`, `dry-run` or `enforce` for publicly exposed bucket findings |
| `S3_MIN_SEVERITY` | `7.0` | Contain buckets only at or above this score |
| `TRIAGE_RULES` | `{}` | JSON suppression and routing rules |
| `DEDUP_TABLE` | | DynamoDB table name; dedup is off when unset |
| `DEDUP_WINDOW_HOURS` | `6` | Re-notify an unchanged finding at most this often |
| `JIRA_BASE_URL` | | Jira Cloud site, e.g. `https://acme.atlassian.net`; Jira is off when unset |
| `JIRA_PROJECT_KEY` | | Project for the issues, e.g. `SEC` |
| `JIRA_CREDENTIALS_PARAMETER` | | SSM SecureString holding `{"email": "...", "api_token": "..."}` |
| `JIRA_ISSUE_TYPE` | `Task` | Issue type to create |
| `JIRA_MIN_SEVERITY` | `7.0` | Ticket only findings at or above this score |
| `JIRA_LABELS` | `guardduty` | Comma-separated labels; `severity-<band>` is always added |
| `JIRA_SET_PRIORITY` | `false` | Map Critical/High/Medium/Low to Highest/High/Medium/Low |

Slack rate limits (HTTP 429) and server errors (5xx) are retried with backoff, honouring the
`Retry-After` header.

## Suppression and routing

Known-noisy findings can be dropped, and findings can go to different Slack channels by severity,
account or instance tag. Rules are JSON in `TRIAGE_RULES`; the Terraform module builds it from the
`triage_rules` variable:

```hcl
triage_rules = {
  suppress = [
    # port probes on intentionally public instances are expected
    { types = ["Recon:EC2/PortProbeUnprotectedPort"], max_severity = 5 }
  ]
  routes = [
    { name = "critical", min_severity = 7, webhook_parameter = "/security/slack-critical" },
    { name = "payments", accounts = ["210987654321"], webhook_parameter = "/security/slack-payments" }
  ]
}

route_webhook_parameters = ["/security/slack-critical", "/security/slack-payments"]
```

- **Suppressed** findings are logged with the rule that matched, and never notified or contained.
- **Routes** are evaluated in order; the first match wins, and anything else goes to the default
  webhook.
- Every webhook parameter a route uses must be listed in `route_webhook_parameters`, so the
  function's IAM policy can read it.
- Rules are validated on every invocation. A malformed rule makes the function fail loudly (it
  shows up in the Lambda `Errors` metric) instead of silently matching nothing.

Every condition and option is documented in [docs/rules.md](docs/rules.md).

## Repeat findings

GuardDuty re-publishes a finding each time it sees the activity again, so one persistent scanner
can produce dozens of identical alerts a day. With deduplication on (`enable_dedup = true`, the
default):

| Situation | What happens |
|-----------|--------------|
| First time a finding ID is seen | Notify |
| Same finding, severity went up | Notify straight away, saying it escalated |
| Same finding, unchanged, within `DEDUP_WINDOW_HOURS` | Log only |
| Same finding, unchanged, window has passed | Notify once more as a reminder, saying why |

State lives in a small on-demand DynamoDB table keyed by finding ID, with a 30-day TTL and
encryption at rest. Writes are conditional, so two concurrent invocations for the same finding
can't both notify. Duplicates also skip containment, which already ran the first time.

## Instance isolation

For Critical and High findings about an EC2 instance (for example
`Backdoor:EC2/C&CActivity.B`, `CryptoCurrency:EC2/BitcoinTool.B`):

1. The function finds or creates a `guardduty-quarantine` security group in the instance's VPC,
   with no inbound rules and its default outbound rule removed.
2. It records the instance's current security groups in the
   `guardduty:previous-security-groups` tag.
3. It replaces the groups on every network interface of the instance with the quarantine group.

| Mode | Behaviour |
|------|-----------|
| `off` | Nothing; no EC2 permissions are granted |
| `dry-run` (default) | Describes the instance and reports what it would change, in the logs and the Slack message |
| `enforce` | Makes the change |

Things to know:

- Security group changes don't cut connections that are already established and tracked. For an
  active intrusion, follow up with a network ACL change, an EBS snapshot for forensics and stopping
  the instance.
- To roll back, restore the groups listed in the `guardduty:previous-security-groups` tag.
- Instances in an Auto Scaling group may be replaced by health checks once isolated; take a
  snapshot first if you need evidence.

## Credential containment

For Critical and High findings about an access key (for example
`UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` or
`CredentialAccess:IAMUser/AnomalousBehavior`):

| Credential | What `enforce` does |
|------------|---------------------|
| IAM user key (`AKIA...`) | Sets the key to **Inactive** (not deleted, so it can be re-enabled) and tags the user with the finding ID |
| Role session (`ASIA...`) | Adds the `AWSRevokeOlderSessions` inline policy to the role, denying every action to sessions issued before now. Workloads recover as soon as they re-assume the role |
| Root | Nothing automatic; the message asks for manual action |

After the investigation, rotate the key or fix the leak, then re-enable the key or remove the
revoke policy. `dry-run` reports what it would do without touching IAM.

## Public bucket containment

For High and Critical findings that say a bucket is reachable by the public:

| Finding type | Meaning |
|--------------|---------|
| `Policy:S3/BucketAnonymousAccessGranted` | A bucket policy or ACL grants access to anyone on the internet |
| `Policy:S3/BucketPublicAccessGranted` | A bucket policy or ACL grants access to all AWS users |
| `Policy:S3/BucketBlockPublicAccessDisabled` | Block Public Access was turned off for the bucket |

`enforce` turns on all four S3 Block Public Access settings for that bucket. That overrides any
public ACL or bucket policy without deleting or editing them, so no data or configuration is lost.
Before changing anything, the function:

1. reads the bucket's tags and **skips** it if it carries `guardduty-triage:allow-public = true`
   (for static website origins and other buckets that are public on purpose);
2. reports `already-blocked` and changes nothing if all four settings are already on;
3. saves the current settings in the `guardduty:previous-public-access-block` tag (for example
   `BlockPublicAcls=true IgnorePublicAcls=true BlockPublicPolicy=false RestrictPublicBuckets=false`,
   or `none`), and the finding ID in `guardduty:public-access-blocked-by-finding`, keeping every
   existing tag.

To undo it, restore the four settings recorded in the tag:

```bash
aws s3api get-bucket-tagging --bucket acme-customer-exports
aws s3api put-public-access-block --bucket acme-customer-exports \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=false
```

Other S3 findings (unusual access patterns, possible exfiltration) and the account-level
`Policy:S3/AccountBlockPublicAccessDisabled` are reported with a "manual action needed" note rather
than acted on, because the right response depends on who is accessing the data and why.

`Policy:S3/BucketBlockPublicAccessDisabled` is usually Low severity, so it is only contained if you
lower `S3_MIN_SEVERITY` and the EventBridge `min_severity` to include it.

## Jira tickets

Slack gets attention; a ticket gets follow-up. With Jira configured, every **new** High or
Critical finding also opens an issue through the Jira Cloud REST API, and the Slack alert links
to it:

```text
🎫 Jira SEC-142
```

The issue's summary is `[GuardDuty High 8] <finding title>`. Its description, in Atlassian Document
Format, lists the finding type, resource, account, region, severity and finding ID, then the
description and a link to the finding in the GuardDuty console. Labels are `guardduty` (or your
`jira_labels`) plus `severity-high` / `severity-critical`, so a Jira filter or dashboard can pick
them up.

```hcl
jira_base_url              = "https://acme.atlassian.net"
jira_project_key           = "SEC"
jira_credentials_parameter = "/security/jira"
```

```bash
aws ssm put-parameter --name /security/jira --type SecureString \
  --value '{"email": "secops-bot@example.com", "api_token": "<API token>"}'
```

- **One ticket per finding.** Tickets are only created for new findings, so with deduplication on
  (the default), reminders and severity increases don't open duplicates. Without deduplication,
  every notification of a qualifying finding opens one.
- **Never blocks the alert.** If Jira is down, rate-limited past three retries, or rejects the
  request, the Slack message still goes out with a note saying the ticket couldn't be created, and
  the error is in the log line.
- **Credentials.** Use an API token for a dedicated bot account with permission to create issues in
  that project only. The token lives in SSM, and the function's role can read only that parameter.
- **Priorities.** `jira_set_priority = true` maps bands to Jira's default priority names. Leave it
  off if your project uses different ones.

## IAM permissions

The Terraform module builds the function's policy from the modes you choose:

| Permission | Granted when | Scope |
|------------|--------------|-------|
| `logs:CreateLogStream`, `logs:PutLogEvents` | always | The function's own log group |
| `ssm:GetParameter` | always | The default webhook parameter and `route_webhook_parameters` |
| `kms:Decrypt` | `webhook_kms_key_arn` is set | That key |
| `ssm:GetParameter` | `jira_base_url` is set | The Jira credentials parameter |
| `dynamodb:GetItem`, `dynamodb:PutItem` | `enable_dedup = true` | The dedup table |
| `ec2:DescribeInstances`, `ec2:DescribeSecurityGroups` | `isolation_mode` is `dry-run` or `enforce` | `*` (describe calls can't be scoped) |
| `ec2:CreateSecurityGroup`, `ec2:RevokeSecurityGroupEgress`, `ec2:ModifyNetworkInterfaceAttribute`, `ec2:CreateTags` | `isolation_mode = "enforce"` | `*` |
| `iam:UpdateAccessKey`, `iam:TagUser`, `iam:PutRolePolicy` | `credential_mode = "enforce"` | Users and roles in the same account |
| `s3:GetBucketPublicAccessBlock`, `s3:GetBucketTagging` | `s3_mode` is `dry-run` or `enforce` | Buckets |
| `s3:PutBucketPublicAccessBlock`, `s3:PutBucketTagging` | `s3_mode = "enforce"` | Buckets |

With every containment mode `off` and dedup disabled, the function can only write logs and read its webhook.

## Terraform reference

### Inputs

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `slack_webhook_parameter` | `string` | | SSM SecureString holding the default webhook URL (required) |
| `name` | `string` | `"guardduty-triage"` | Name for the function, role, log group and rule |
| `webhook_kms_key_arn` | `string` | `null` | Customer managed KMS key for the webhook parameter; leave null for `aws/ssm` |
| `min_severity` | `number` | `4` | Findings at or above this score invoke the function (1 to 10) |
| `isolation_mode` | `string` | `"dry-run"` | `off`, `dry-run` or `enforce` |
| `isolation_min_severity` | `number` | `7` | Isolate only at or above this score |
| `credential_mode` | `string` | `"dry-run"` | `off`, `dry-run` or `enforce` |
| `credential_min_severity` | `number` | `7` | Contain credentials only at or above this score |
| `s3_mode` | `string` | `"dry-run"` | `off`, `dry-run` or `enforce` for publicly exposed buckets |
| `s3_min_severity` | `number` | `7` | Contain buckets only at or above this score (1 to 10) |
| `jira_base_url` | `string` | `null` | Jira Cloud site URL; `null` turns tickets off |
| `jira_project_key` | `string` | `null` | Project key for tickets (required with `jira_base_url`) |
| `jira_credentials_parameter` | `string` | `null` | SSM SecureString with the Jira email and API token (required with `jira_base_url`) |
| `jira_issue_type` | `string` | `"Task"` | Issue type to create |
| `jira_min_severity` | `number` | `7` | Ticket only findings at or above this score |
| `jira_labels` | `list(string)` | `["guardduty"]` | Labels on every ticket |
| `jira_set_priority` | `bool` | `false` | Map severity bands to Jira priorities |
| `triage_rules` | `any` | `{}` | Suppression and routing rules (see [docs/rules.md](docs/rules.md)) |
| `route_webhook_parameters` | `list(string)` | `[]` | Extra SSM parameters used by routes |
| `enable_dedup` | `bool` | `true` | Create the DynamoDB table and suppress repeats |
| `dedup_window_hours` | `number` | `6` | Reminder interval for unchanged findings |
| `log_retention_days` | `number` | `30` | Function log retention |
| `tags` | `map(string)` | `{ Project = "guardduty-auto-triage" }` | Applied to every resource via `default_tags` |

### Outputs

| Name | Description |
|------|-------------|
| `function_name` | Name of the triage Lambda function |
| `function_arn` | ARN of the triage Lambda function |
| `event_rule_arn` | ARN of the EventBridge rule that forwards findings |
| `dedup_table_name` | DynamoDB table name, or `null` when dedup is disabled |

## Testing end to end

GuardDuty can generate sample findings, which flow through EventBridge like real ones:

```bash
DETECTOR=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)

aws guardduty create-sample-findings --detector-id "$DETECTOR" \
  --finding-types \
    "UnauthorizedAccess:EC2/SSHBruteForce" \
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS" \
    "Policy:S3/BucketAnonymousAccessGranted"
```

Within a minute or two you should see the Slack messages, and the function's decisions in its log
group. Sample findings refer to resources that don't exist, so keep containment in `dry-run` while
testing; in `enforce` mode the containment step will report a failure.

Invoke the function directly with a fixture from the test suite:

```bash
aws lambda invoke --function-name guardduty-triage \
  --payload fileb://tests/fixtures/ssh_bruteforce.json response.json
cat response.json
```

## Observability

Every invocation writes one structured JSON log line with the finding ID, type, severity, band,
resource, whether it notified, the route, the dedup decision and the containment result. That
makes CloudWatch Logs Insights queries straightforward:

```sql
fields @timestamp, type, severity, notified, route, dedup
| filter ispresent(finding_id)
| stats count(*) as findings by type, notified
| sort findings desc
```

```sql
fields @timestamp, finding_id, resource, containment.action, containment.error
| filter ispresent(containment.kind)
| sort @timestamp desc
```

Lambda's own `Errors` and `Throttles` metrics are worth an alarm: a failing triage function means
findings are going unseen.

## Multi-region and multi-account

- **Regions.** GuardDuty findings are regional and EventBridge rules only see events in their own
  region. Deploy the module in every region where GuardDuty is enabled (one Terraform workspace or
  provider alias per region). Webhook parameters must exist in each region.
- **Accounts.** In an AWS Organization, GuardDuty's delegated administrator account receives
  findings from all member accounts. Deploy the module there to cover the whole organization from
  one place, and use `accounts` in routes to send each team its own findings. Containment then acts
  in the administrator account only; cross-account containment is on the roadmap.

## Project layout

```text
guardduty-auto-triage/
├── src/triage/
│   ├── handler.py      # Lambda entry point (triage.handler.lambda_handler)
│   ├── finding.py      # parse the EventBridge event, severity bands, console URL
│   ├── rules.py        # suppression and routing rules from TRIAGE_RULES
│   ├── dedup.py        # DynamoDB-backed repeat suppression
│   ├── slack.py        # Block Kit message
│   ├── delivery.py     # webhook lookup (env or SSM) and POST with retries
│   ├── remediation.py  # EC2 isolation into a quarantine security group
│   ├── credentials.py  # access key deactivation and role session revocation
│   ├── s3.py           # Block Public Access for publicly exposed buckets
│   └── jira.py         # Jira Cloud issues for serious findings
├── infra/              # Terraform: EventBridge rule, Lambda, IAM, logs, DynamoDB
├── docs/rules.md       # suppression and routing reference
└── tests/
    └── fixtures/       # sample GuardDuty events
```

The deployment package is just the `src/` directory, zipped by Terraform's `archive_file`.

## Development

```bash
pip install -e '.[dev]'
pytest                 # unit tests; AWS calls are mocked
ruff check . && ruff format --check .
cd infra && terraform fmt -check && terraform init -backend=false && terraform validate
```

CI runs ruff, pytest and `terraform fmt`/`validate` on every push and pull request.

## Security considerations

- **Automated containment can cause outages.** Isolating an instance, revoking a role's sessions
  or blocking public access to a bucket interrupts whatever depends on it. That is why every mode
  defaults to `dry-run` and only acts on High and Critical findings. Review a few weeks of dry-run output before enabling `enforce`.
- **The webhook URL is a secret.** Anyone with it can post to the channel. Keep it in an SSM
  SecureString, not in Terraform variables or plain environment variables.
- **Containment is reversible by design.** Keys are deactivated, not deleted; security groups are
  saved in a tag; the revoke policy only denies sessions issued before it was added; a bucket's
  previous Block Public Access settings are saved in a tag.
- **Least privilege.** The function's write permissions exist only for the modes you enable, and
  IAM write actions are limited to the same account.

## Roadmap

Planned work, roughly in order:

- [ ] Cross-account containment from the delegated administrator
- [ ] CloudWatch metrics in Embedded Metric Format
- [ ] Sample finding fixtures for each finding family
- [ ] Runbook links per finding type in the Slack message
- [ ] LocalStack integration test
- [ ] Human approval for isolation through Slack interactive buttons
- [ ] Forensic EBS snapshots before isolation
- [ ] EKS findings: cordon the node and label the pod
- [ ] Malware Protection findings
- [ ] Comment on the existing Jira ticket when a finding escalates or recurs
- [ ] Account-level Block Public Access findings

Changes are recorded in [CHANGELOG.md](CHANGELOG.md).

## Contributing

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first; in
short: containment stays opt-in and reversible, IAM permissions follow the mode, and every new
behaviour has tests.

Built by AI agent.

## License

[MIT](LICENSE)
