# Suppression and routing rules

`TRIAGE_RULES` holds a JSON object with two optional lists, `suppress` and `routes`. In
Terraform, set the `triage_rules` variable and the module encodes it for you.

## Conditions

Every suppress rule and route is a set of conditions. All conditions in a rule must hold; a
condition you leave out matches anything.

| Key | Type | Matches when |
|-----|------|--------------|
| `types` | list of strings | the finding type equals an entry, or starts with it if the entry ends in `*` (e.g. `"Recon:EC2/*"`) |
| `accounts` | list of strings | the finding's account ID is in the list |
| `min_severity` | number | severity is at least this value |
| `max_severity` | number | severity is at most this value |
| `resource_tags` | object | the affected instance carries every listed tag with that exact value |

## Suppress

A finding that matches any suppress rule is logged with the index of the rule and dropped:
no Slack message and no isolation. An empty rule (`{}`) is rejected because it would drop
everything.

```json
{
  "suppress": [
    {"types": ["Recon:EC2/PortProbeUnprotectedPort"], "max_severity": 5},
    {"accounts": ["111111111111"], "resource_tags": {"Environment": "sandbox"}}
  ]
}
```

## Routes

Routes pick the Slack webhook. They are checked in order and the first match wins; findings that
match no route use the default webhook (`SLACK_WEBHOOK_PARAMETER`). Each route needs either a
`webhook_parameter` (an SSM SecureString, recommended) or a `webhook_url`. `name` shows up in
the function's logs.

```json
{
  "routes": [
    {"name": "critical", "min_severity": 7, "webhook_parameter": "/security/slack-critical"},
    {"name": "payments", "accounts": ["222222222222"], "webhook_parameter": "/payments/slack-security"}
  ]
}
```

List every route parameter in the Terraform variable `route_webhook_parameters` so the function
role is allowed to read it.

## Validation

Unknown keys, a non-list `types`/`accounts`, an empty suppress rule or a route without a webhook
make the function fail fast with a clear error, so a typo can't silently suppress findings.

Lambda environment variables are limited to 4 KB in total; keep rules compact.
