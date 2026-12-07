# Contributing to guardduty-auto-triage

Thanks for helping improve this project. The function can change security groups and disable
credentials in production accounts, so changes are held to a high standard of safety and clarity.
This guide explains how to work on it.

## Principles

1. **Containment is opt-in.** Every action that changes an account has a mode setting with `off`,
   `dry-run` and `enforce`, defaults to `dry-run`, and only applies above a severity threshold.
2. **Containment is reversible.** Prefer actions that can be undone (deactivate, tag, add a deny
   policy) over destructive ones (delete, terminate). Record what is needed to undo the change.
3. **A human is always told.** If containment fails, the Slack message still goes out and says so.
   Exceptions in containment are caught and reported, never allowed to stop the notification.
4. **Permissions follow the mode.** The Terraform module only grants write permissions for modes set
   to `enforce`, scoped as tightly as the API allows.
5. **Standard library only at runtime.** The function uses the Python standard library and the
   boto3 included in the Lambda runtime. No runtime dependencies means no packaging step and a small
   supply-chain surface.

## Development setup

```bash
git clone https://github.com/surajm2021/guardduty-auto-triage.git
cd guardduty-auto-triage
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

Run what CI runs:

```bash
ruff check .
ruff format --check .
pytest -q
cd infra
terraform fmt -check
terraform init -backend=false -input=false
terraform validate
```

## Tests

- AWS calls are mocked (moto or stubbed clients), so tests need no credentials.
- Sample events live in `tests/fixtures/`. When adding support for a new finding family, add a real
  (anonymised) event for it: replace account IDs with `123456789012`, and IPs with documentation
  ranges such as `198.51.100.0/24`.
- Every containment action needs tests for `off`, `dry-run`, `enforce`, below-threshold findings and
  a failing API call.

## Adding a containment action

1. Put the logic in its own module under `src/triage/` with a function that takes the client, the
   finding details and the mode, and returns a result dict with at least `action` and `mode`.
2. Add a `describe` function that turns the result into one line for the Slack message, with
   "Dry run: would ..." wording for `dry-run`.
3. Wire it into `contain()` in `handler.py` behind its own `*_MODE` and `*_MIN_SEVERITY` environment
   variables.
4. In `infra/`, add a variable for the mode (with validation), pass it to the function, and add a
   `dynamic "statement"` to the IAM policy that only exists when the mode needs it.
5. Document it in the README (containment section, configuration table, IAM permissions table,
   Terraform inputs) and in `CHANGELOG.md`.

## Changing the Slack message

The message is Block Kit JSON built in `slack.py`. Keep the header short (Slack truncates at 150
characters), keep the console link in the context block, and check long descriptions are still
truncated. Paste a screenshot of the rendered message in the pull request.

## Commit messages

- Imperative mood, capitalised, no trailing full stop: `Add forensic snapshots before isolation`.
- Subject under about 72 characters; use the body for the reasoning.
- Call out any change to default behaviour or IAM permissions.

## Pull request checklist

- [ ] `ruff`, `pytest` and `terraform fmt`/`validate` pass
- [ ] new account-changing behaviour is opt-in, defaults to `dry-run` and is reversible
- [ ] IAM permissions are added only for the mode that needs them
- [ ] README and CHANGELOG are updated

## Reporting security issues

Please don't open a public issue for a vulnerability in this project. Contact the maintainer
privately through GitHub first, and allow time for a fix before disclosing.

## License

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
