"""Evaluation pipeline: rules -> severity overrides -> waivers -> report."""

from __future__ import annotations

import datetime as _dt

from .models import Finding, Plan, Report, Severity, WaivedFinding
from .policy import Policy, PolicyError
from .rules import RULES


def evaluate(plan: Plan, policy: Policy, today: _dt.date | None = None) -> Report:
    today = today or _dt.date.today()
    unknown_disabled = policy.disabled_rules - set(RULES)
    if unknown_disabled:
        raise PolicyError(
            f"disabled_rules names unknown rule(s): {sorted(unknown_disabled)}"
        )
    unknown_overrides = set(policy.severity_overrides) - set(RULES)
    if unknown_overrides:
        raise PolicyError(
            f"severity_overrides names unknown rule(s): {sorted(unknown_overrides)}"
        )
    for waiver in policy.waivers:
        if waiver.rule_id not in RULES:
            raise PolicyError(f"waiver names unknown rule {waiver.rule_id!r}")

    findings: list[Finding] = []
    for rule_id, rule in RULES.items():
        if rule_id in policy.disabled_rules:
            continue
        for finding in rule.fn(plan, policy):
            override = policy.severity_overrides.get(rule_id)
            if override is not None and override != finding.severity:
                finding = Finding(
                    rule_id=finding.rule_id,
                    severity=override,
                    address=finding.address,
                    message=finding.message,
                    evidence=finding.evidence,
                    remediation=finding.remediation,
                    path=finding.path,
                )
            findings.append(finding)

    active: list[Finding] = []
    waived: list[WaivedFinding] = []
    expired_reported: set[int] = set()
    for finding in findings:
        match = next((w for w in policy.waivers if w.matches(finding)), None)
        if match is None:
            active.append(finding)
        elif match.is_expired(today):
            active.append(finding)
            if (
                id(match) not in expired_reported
                and "waiver-expired" not in policy.disabled_rules
            ):
                expired_reported.add(id(match))
                active.append(
                    Finding(
                        rule_id="waiver-expired",
                        severity=Severity.HIGH,
                        address=finding.address,
                        message=(
                            f"waiver for {match.rule_id} on "
                            f"{match.address_glob!r} expired on "
                            f"{match.expires.isoformat()}; the finding is "
                            "active again"
                        ),
                        remediation="Fix the resource or renew the waiver "
                        "with a fresh review and expiry date.",
                    )
                )
        else:
            waived.append(
                WaivedFinding(
                    finding=finding,
                    reason=match.reason,
                    expires=match.expires.isoformat(),
                    approved_by=match.approved_by,
                )
            )

    active.sort(key=lambda f: (-f.severity, f.address, f.rule_id, f.path))
    waived.sort(key=lambda w: (w.finding.address, w.finding.rule_id))
    return Report(plan=plan, findings=active, waived=waived, fail_on=policy.fail_on)
