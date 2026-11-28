# guardduty-auto-triage

_Built and maintained with an AI coding agent (Claude, by Anthropic) under the direction of [@surajm2021](https://github.com/surajm2021)._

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

Slack rate limits (HTTP 429) and 5xx errors are retried with backoff, honouring `Retry-After`.

## Layout

```
src/triage/
  finding.py   # parse the EventBridge event, severity bands, console URL
  slack.py     # Block Kit message
  delivery.py  # webhook lookup (env or SSM) and POST with retries
  handler.py   # Lambda entry point (triage.handler.lambda_handler)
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
