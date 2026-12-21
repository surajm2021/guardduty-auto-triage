# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it is released.

## [Unreleased]

### Added

- Jira tickets (opt-in via `jira_base_url`): new findings at or above `jira_min_severity` (default 7)
  open a Jira Cloud issue with an ADF description, severity labels and optional priority, linked from
  the Slack alert. Credentials come from an SSM SecureString; Jira failures are reported in the alert
  and never block it.
- Public bucket containment (`S3_MODE`, default `dry-run`; Terraform `s3_mode` and
  `s3_min_severity`): for High and Critical public-exposure findings, turn on S3 Block Public Access
  for the bucket, saving its previous settings and the finding ID in tags and keeping existing tags.
  Buckets tagged `guardduty-triage:allow-public = true` are skipped. S3 read permissions are granted
  in `dry-run`, write permissions only in `enforce`.
- Credential containment for access key findings (`CREDENTIAL_MODE`, default `dry-run`): deactivate
  IAM user keys and tag the user, or revoke older sessions of a role with the
  `AWSRevokeOlderSessions` policy; root findings ask for manual action.
- Terraform `credential_mode` and `credential_min_severity`, with IAM write permissions granted only
  in `enforce` mode.
- Deduplication of repeat findings with a DynamoDB table: notify on first sight and on severity
  increases, otherwise at most once per `DEDUP_WINDOW_HOURS`, using conditional writes and a 30-day
  TTL.
- Suppression rules and per-route Slack webhooks via `TRIAGE_RULES`, matching on finding type,
  account, severity and resource tags.
- Opt-in EC2 isolation into a `guardduty-quarantine` security group (`ISOLATION_MODE`, default
  `dry-run`), with the previous groups saved in a tag.
- CI with ruff, pytest and `terraform fmt`/`validate`.
- Terraform root module: EventBridge rule filtered by severity, Lambda function, IAM role, log
  group and optional DynamoDB table.
- Lambda handler that parses findings, maps scores to GuardDuty severity bands and posts a Block Kit
  message to Slack, with retries on 429 and 5xx responses honouring `Retry-After`.
- Webhook lookup from an SSM SecureString parameter or a plain environment variable.
- Detailed README, contributing guide and this changelog.

[Unreleased]: https://github.com/surajm2021/guardduty-auto-triage/commits/main
