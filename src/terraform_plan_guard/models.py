"""Core data model: severities, findings, resource changes and the report."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, raw: str) -> Severity:
        try:
            return cls[raw.strip().upper()]
        except KeyError:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {raw!r} (valid: {valid})") from None

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    address: str
    message: str
    evidence: str = ""
    remediation: str = ""
    path: str = ""

    def fingerprint(self) -> str:
        import hashlib

        raw = f"{self.rule_id}|{self.address}|{self.path}|{self.message}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class ResourceChange:
    address: str
    type: str
    name: str
    mode: str
    actions: tuple[str, ...]
    before: Any = None
    after: Any = None
    after_unknown: Any = None
    before_sensitive: Any = None
    after_sensitive: Any = None
    replace_paths: list[Any] = field(default_factory=list)

    @property
    def is_data(self) -> bool:
        return self.mode == "data"

    @property
    def is_noop(self) -> bool:
        return self.actions in (("no-op",), ("read",), ())

    @property
    def is_create(self) -> bool:
        return self.actions == ("create",)

    @property
    def is_update(self) -> bool:
        return self.actions == ("update",)

    @property
    def is_delete(self) -> bool:
        return self.actions == ("delete",)

    @property
    def is_replace(self) -> bool:
        return set(self.actions) == {"create", "delete"}

    @property
    def create_before_destroy(self) -> bool:
        return self.actions == ("create", "delete")

    @property
    def changed(self) -> bool:
        return not self.is_noop and not self.is_data

    def after_attr(self, key: str, default: Any = None) -> Any:
        if isinstance(self.after, dict):
            return self.after.get(key, default)
        return default

    def before_attr(self, key: str, default: Any = None) -> Any:
        if isinstance(self.before, dict):
            return self.before.get(key, default)
        return default

    def unknown_attr(self, key: str) -> bool:
        """True when after_unknown marks the attribute (or a part of it)
        as computed/unknown at plan time.  Unknown is never "safe"."""
        if not isinstance(self.after_unknown, dict):
            return False
        return _contains_unknown(self.after_unknown.get(key))


def _contains_unknown(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, dict):
        return any(_contains_unknown(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_unknown(v) for v in value)
    return False


@dataclass
class Plan:
    terraform_version: str
    format_version: str
    changes: list[ResourceChange]
    output_changes: dict[str, dict[str, Any]]
    variables: dict[str, dict[str, Any]]
    provider_configs: list[dict[str, Any]]
    source_name: str = "plan.json"

    @property
    def managed_changes(self) -> list[ResourceChange]:
        return [c for c in self.changes if not c.is_data]

    @property
    def changed_resources(self) -> list[ResourceChange]:
        return [c for c in self.changes if c.changed]


@dataclass
class WaivedFinding:
    finding: Finding
    reason: str
    expires: str
    approved_by: str = ""


@dataclass
class Report:
    plan: Plan
    findings: list[Finding]
    waived: list[WaivedFinding]
    fail_on: Severity

    @property
    def passed(self) -> bool:
        return all(f.severity < self.fail_on for f in self.findings)

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.severity >= self.fail_on]

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.label: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return counts

    def summary(self) -> dict[str, Any]:
        actions: dict[str, int] = {}
        for change in self.plan.managed_changes:
            key = "+".join(change.actions) or "no-op"
            actions[key] = actions.get(key, 0) + 1
        return {
            "terraform_version": self.plan.terraform_version,
            "format_version": self.plan.format_version,
            "resources_total": len(self.plan.managed_changes),
            "resources_changed": len(self.plan.changed_resources),
            "actions": dict(sorted(actions.items())),
            "findings": len(self.findings),
            "waived": len(self.waived),
            "blocking": len(self.blocking),
            "by_severity": self.counts_by_severity(),
            "fail_on": self.fail_on.label,
            "verdict": "pass" if self.passed else "fail",
        }
