# guardduty-auto-triage

[![ci](https://github.com/surajm2021/guardduty-auto-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/surajm2021/guardduty-auto-triage/actions/workflows/ci.yml)

Triage Amazon GuardDuty findings with EventBridge and Lambda.

The function parses each finding, maps its score to GuardDuty's severity bands and builds a Slack
message with the details an on-call engineer needs: what happened, which resource, which account
and a link straight to the finding in the console.

| Score | Band |
|-------|------|
| 9.0 - 10.0 | Critical |
| 7.0 - 8.9 | High |
| 4.0 - 6.9 | Medium |
| 1.0 - 3.9 | Low |

## Configuration

| Variable | Purpose |
|----------|---------|
| `SLACK_WEBHOOK_PARAMETER` | Name of an SSM SecureString that holds the Slack webhook URL (recommended) |
| `SLACK_WEBHOOK_URL` | Webhook URL in plain text; handy for testing |
| `MIN_SEVERITY` | Only notify at or above this score. Default `4.0` (Medium and up) |
| `ISOLATION_MODE` | `off`, `dry-run` (default) or `enforce`; see below |
| `ISOLATION_MIN_SEVERITY` | Isolate instances only at or above this score. Default `7.0` (High and up) |
| `CREDENTIAL_MODE` | `off`, `dry-run` (default) or `enforce` for access key findings; see below |
| `CREDENTIAL_MIN_SEVERITY` | Contain credentials only at or above this score. Default `7.0` |
| `TRIAGE_RULES` | JSON suppression and routing rules (see below) |
| `DEDUP_TABLE` | DynamoDB table used to stop repeat notifications (created by Terraform when `enable_dedup = true`) |
| `DEDUP_WINDOW_HOURS` | Re-notify an unchanged finding at most this often. Default `6` |

Slack rate limits (HTTP 429) and 5xx errors are retried with backoff, honouring `Retry-After`.

## Credential containment

For High and Critical findings about an access key (for example
`UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`):

| Credential | What `enforce` does |
|------------|---------------------|
| IAM user key (`AKIA...`) | Sets the key to **Inactive** (not deleted, so it can be re-enabled) and tags the user with the finding ID |
| Role session (`ASIA...`) | Adds the `AWSRevokeOlderSessions` inline policy to the role, denying every action to sessions issued before now. The workload recovers as soon as it re-assumes the role |
| Root | Nothing automatic; the message asks for manual action |

`dry-run` (default) reports what it would do. Rotate the key or fix the leak, then remove the
revoke policy or re-enable the key once the investigation is done. The Terraform module only
grants `iam:UpdateAccessKey`, `iam:TagUser` and `iam:PutRolePolicy` when `credential_mode` is
`enforce`, scoped to users and roles in the same account.

## Repeat findings

GuardDuty re-publishes a finding each time it sees the activity again, so one noisy scanner can
mean dozens of identical messages. With `DEDUP_TABLE` set, a finding is notified the first time,
again straight away if its severity goes up, and otherwise at most once per
`DEDUP_WINDOW_HOURS` as a reminder (the message says why it was re-sent). State is a small
on-demand DynamoDB table with a 30-day TTL, written with conditional puts so two concurrent
invocations can't both notify. Duplicates also skip isolation, which already ran the first time.

## Suppression and routing

Known-noisy findings can be dropped, and findings can go to different Slack channels by
severity, account or instance tag. Rules are JSON in `TRIAGE_RULES` (the Terraform module builds
it from the `triage_rules` variable):

```json
{
  "suppress": [{"types": ["Recon:EC2/PortProbeUnprotectedPort"], "max_severity": 5}],
  "routes": [{"name": "critical", "min_severity": 7, "webhook_parameter": "/security/slack-critical"}]
}
```

Suppressed findings are logged but never notified or isolated. The first matching route wins;
anything else uses the default webhook. See [docs/rules.md](docs/rules.md) for every option.

## Instance isolation

For High and Critical findings on an EC2 instance, the function can move every network interface
of the instance into a `guardduty-quarantine` security group with no inbound or outbound rules.
The previous groups are saved in the `guardduty:previous-security-groups` tag so the change is
easy to revert after the investigation.

- `dry-run` (default) only reports what it would do, in the logs and in the Slack message.
- `enforce` makes the change. Start with `dry-run` and watch it for a while first.
- Security group changes don't drop connections that are already established. For an active
  intrusion, follow up with a NACL change, a snapshot and stopping the instance.
- If isolation fails, the Slack message still goes out and says so.

## Deploy

The `infra/` directory is a small Terraform root module: an EventBridge rule that matches
GuardDuty findings at or above `min_severity`, the Lambda function, its IAM role and a log group.

```bash
# store the webhook once
aws ssm put-parameter --name /security/slack-webhook --type SecureString \
  --value 'https://hooks.slack.com/services/...'

cd infra
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform apply
```

Deploy it in each region where GuardDuty is enabled, or in the delegated administrator account
if you aggregate findings there. The role can only write its own logs and read the one SSM
parameter (plus `kms:Decrypt` on `webhook_kms_key_arn` if you use a customer managed key). EC2
permissions are only added when `isolation_mode` is `dry-run` (describe only) or `enforce`.

## Layout

```
src/triage/
  finding.py   # parse the EventBridge event, severity bands, console URL
  slack.py     # Block Kit message
  delivery.py  # webhook lookup (env or SSM) and POST with retries
  remediation.py  # opt-in EC2 isolation into a quarantine security group
  credentials.py  # opt-in access key deactivation and role session revocation
  rules.py     # suppression and routing rules from TRIAGE_RULES
  dedup.py     # DynamoDB-backed repeat-notification suppression
  handler.py   # Lambda entry point (triage.handler.lambda_handler)
infra/         # Terraform: EventBridge rule, Lambda, IAM, logs
tests/
  fixtures/    # sample GuardDuty events
```

The Lambda only depends on the standard library (and the boto3 that ships with the runtime), so
the deployment package is just the `src/` directory.

## Development

```bash
pip install -e '.[dev]'
pytest
```

## License

MIT

---

_Built by AI agent._
