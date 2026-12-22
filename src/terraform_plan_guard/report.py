"""Report renderers: text, JSON, Markdown (PR comment) and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from .models import Finding, Report, Severity
from .rules import RULES

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "rule": finding.rule_id,
        "severity": finding.severity.label,
        "address": finding.address,
        "path": finding.path,
        "message": finding.message,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "fingerprint": finding.fingerprint(),
    }


def render_json(report: Report) -> str:
    payload = {
        "summary": report.summary(),
        "findings": [_finding_dict(f) for f in report.findings],
        "waived": [
            {
                **_finding_dict(w.finding),
                "waiver": {
                    "reason": w.reason,
                    "expires": w.expires,
                    "approved_by": w.approved_by,
                },
            }
            for w in report.waived
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_text(report: Report) -> str:
    summary = report.summary()
    lines = [
        f"terraform-plan-guard: {summary['verdict'].upper()} "
        f"(fail on >= {summary['fail_on']})",
        f"plan: terraform {summary['terraform_version']}, "
        f"{summary['resources_changed']}/{summary['resources_total']} "
        f"resources change, actions {summary['actions']}",
        f"findings: {summary['findings']} "
        f"({summary['blocking']} blocking), waived: {summary['waived']}",
        "",
    ]
    if not report.findings:
        lines.append("No findings.")
    for finding in report.findings:
        lines.append(
            f"[{finding.severity.label.upper()}] {finding.rule_id} "
            f"{finding.address}" + (f" ({finding.path})" if finding.path else "")
        )
        lines.append(f"  {finding.message}")
        if finding.evidence:
            lines.append(f"  evidence: {finding.evidence}")
        if finding.remediation:
            lines.append(f"  fix: {finding.remediation}")
    if report.waived:
        lines.append("")
        lines.append("Waived (suppressed by an unexpired waiver):")
        for waived in report.waived:
            lines.append(
                f"  [{waived.finding.severity.label.upper()}] "
                f"{waived.finding.rule_id} {waived.finding.address} — "
                f"{waived.reason} (expires {waived.expires})"
            )
    return "\n".join(lines) + "\n"


def render_markdown(report: Report) -> str:
    summary = report.summary()
    verdict = "✅ pass" if report.passed else "❌ fail"
    lines = [
        "## terraform-plan-guard",
        "",
        f"**Verdict:** {verdict} (fail on ≥ {summary['fail_on']}) · "
        f"**Changed:** {summary['resources_changed']}/"
        f"{summary['resources_total']} resources · "
        f"**Findings:** {summary['findings']} "
        f"({summary['blocking']} blocking) · **Waived:** {summary['waived']}",
        "",
    ]
    if report.findings:
        lines += [
            "| Severity | Rule | Resource | Finding |",
            "|---|---|---|---|",
        ]
        for finding in report.findings:
            message = finding.message.replace("|", "\\|")
            lines.append(
                f"| {finding.severity.label} | `{finding.rule_id}` | "
                f"`{finding.address}` | {message} |"
            )
        lines.append("")
    else:
        lines += ["No findings.", ""]
    if report.waived:
        lines += ["<details><summary>Waived findings</summary>", ""]
        for waived in report.waived:
            lines.append(
                f"- `{waived.finding.rule_id}` on `{waived.finding.address}` "
                f"— {waived.reason} (expires {waived.expires})"
            )
        lines += ["", "</details>", ""]
    return "\n".join(lines)


def render_sarif(report: Report, version: str) -> str:
    used_rule_ids = sorted({f.rule_id for f in report.findings})
    rules_meta = []
    for rule_id in used_rule_ids:
        rule = RULES.get(rule_id)
        rules_meta.append(
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule.title if rule else rule_id},
                "fullDescription": {"text": rule.description if rule else rule_id},
            }
        )
    results = []
    for finding in report.findings:
        text = f"{finding.address}: {finding.message}"
        if finding.remediation:
            text += f" Fix: {finding.remediation}"
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.plan.source_name}
                        },
                        "logicalLocations": [
                            {
                                "name": finding.address,
                                "kind": "resource",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {"terraformPlanGuard/v1": finding.fingerprint()},
                "properties": {
                    "severity": finding.severity.label,
                    "address": finding.address,
                    "path": finding.path,
                },
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "terraform-plan-guard",
                        "version": version,
                        "informationUri": "https://github.com/MateusMalves/terraform-plan-guard",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
