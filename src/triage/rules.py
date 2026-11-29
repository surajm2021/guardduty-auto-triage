"""Suppression and routing rules.

Rules come from the TRIAGE_RULES environment variable as JSON:

    {
      "suppress": [
        {"types": ["Recon:EC2/PortProbeUnprotectedPort"], "max_severity": 5},
        {"accounts": ["111111111111"], "resource_tags": {"Environment": "sandbox"}}
      ],
      "routes": [
        {"min_severity": 7, "webhook_parameter": "/security/slack-critical"},
        {"accounts": ["222222222222"], "webhook_parameter": "/payments/slack-security"}
      ]
    }

A finding is dropped if any suppress rule matches. Otherwise it goes to the
first matching route, or to the default webhook if no route matches.
"""

import json
import os
from dataclasses import dataclass, field

from triage.finding import Finding

MATCH_KEYS = {"types", "accounts", "min_severity", "max_severity", "resource_tags"}
ROUTE_KEYS = MATCH_KEYS | {"webhook_parameter", "webhook_url", "name"}


class RulesError(ValueError):
    pass


@dataclass(frozen=True)
class Match:
    """All given conditions must hold; an empty Match matches everything."""

    types: tuple[str, ...] = ()
    accounts: tuple[str, ...] = ()
    min_severity: float | None = None
    max_severity: float | None = None
    resource_tags: dict = field(default_factory=dict, hash=False)

    def matches(self, f: Finding) -> bool:
        if self.types and not any(_type_matches(pattern, f.type) for pattern in self.types):
            return False
        if self.accounts and f.account_id not in self.accounts:
            return False
        if self.min_severity is not None and f.severity < self.min_severity:
            return False
        if self.max_severity is not None and f.severity > self.max_severity:
            return False
        for key, value in self.resource_tags.items():
            if f.resource_tags.get(key) != value:
                return False
        return True


@dataclass(frozen=True)
class Route:
    match: Match
    webhook_parameter: str | None = None
    webhook_url: str | None = None
    name: str = ""


@dataclass(frozen=True)
class Rules:
    suppress: tuple[Match, ...] = ()
    routes: tuple[Route, ...] = ()

    def suppressed_by(self, f: Finding) -> int | None:
        """Index of the first suppress rule that matches, or None."""
        for i, rule in enumerate(self.suppress):
            if rule.matches(f):
                return i
        return None

    def route_for(self, f: Finding) -> Route | None:
        return next((r for r in self.routes if r.match.matches(f)), None)


def _type_matches(pattern: str, finding_type: str) -> bool:
    """Exact match, or prefix match when the pattern ends with '*'."""
    if pattern.endswith("*"):
        return finding_type.startswith(pattern[:-1])
    return finding_type == pattern


def _match(raw: dict, where: str) -> Match:
    for key in ("types", "accounts"):
        if key in raw and not isinstance(raw[key], list):
            raise RulesError(f"{where}.{key} must be a list")
    tags = raw.get("resource_tags", {})
    if not isinstance(tags, dict):
        raise RulesError(f"{where}.resource_tags must be an object")
    return Match(
        types=tuple(raw.get("types", [])),
        accounts=tuple(str(a) for a in raw.get("accounts", [])),
        min_severity=float(raw["min_severity"]) if "min_severity" in raw else None,
        max_severity=float(raw["max_severity"]) if "max_severity" in raw else None,
        resource_tags={str(k): str(v) for k, v in tags.items()},
    )


def parse(raw: dict) -> Rules:
    unknown = set(raw) - {"suppress", "routes"}
    if unknown:
        raise RulesError(f"unknown key(s): {', '.join(sorted(unknown))}")
    suppress = []
    for i, item in enumerate(raw.get("suppress", [])):
        bad = set(item) - MATCH_KEYS
        if bad:
            raise RulesError(f"suppress[{i}]: unknown key(s) {', '.join(sorted(bad))}")
        if not item:
            raise RulesError(f"suppress[{i}] is empty and would drop every finding")
        suppress.append(_match(item, f"suppress[{i}]"))
    routes = []
    for i, item in enumerate(raw.get("routes", [])):
        bad = set(item) - ROUTE_KEYS
        if bad:
            raise RulesError(f"routes[{i}]: unknown key(s) {', '.join(sorted(bad))}")
        if not item.get("webhook_parameter") and not item.get("webhook_url"):
            raise RulesError(f"routes[{i}] needs webhook_parameter or webhook_url")
        routes.append(
            Route(
                match=_match(item, f"routes[{i}]"),
                webhook_parameter=item.get("webhook_parameter"),
                webhook_url=item.get("webhook_url"),
                name=item.get("name", f"route {i}"),
            )
        )
    return Rules(suppress=tuple(suppress), routes=tuple(routes))


def from_env() -> Rules:
    text = os.environ.get("TRIAGE_RULES", "").strip()
    if not text:
        return Rules()
    try:
        return parse(json.loads(text))
    except json.JSONDecodeError as exc:
        raise RulesError(f"TRIAGE_RULES is not valid JSON: {exc}") from exc
