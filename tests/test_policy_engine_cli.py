import datetime as dt
import json
from pathlib import Path

import pytest
from conftest import TAGS, change, findings_for, plan_json, run

from terraform_plan_guard import Policy, PolicyError, Severity, evaluate, parse_plan
from terraform_plan_guard.cli import main
from terraform_plan_guard.policy import Waiver, load_policy, policy_from_dict
from terraform_plan_guard.report import (
    render_json,
    render_markdown,
    render_sarif,
    render_text,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
TODAY = dt.date(2026, 12, 22)


def ssh_change():
    return change(
        "aws_security_group.ssh",
        "aws_security_group",
        ["create"],
        after={
            "ingress": [
                {
                    "from_port": 22,
                    "to_port": 22,
                    "protocol": "tcp",
                    "cidr_blocks": ["0.0.0.0/0"],
                }
            ],
            "tags": TAGS,
        },
    )


# --- waivers ------------------------------------------------------------------


def test_unexpired_waiver_suppresses_and_is_reported():
    policy = Policy(
        waivers=(
            Waiver(
                "public-ingress",
                "aws_security_group.ssh",
                "break-glass bastion, SEC-9",
                dt.date(2027, 1, 31),
                "platform",
            ),
        )
    )
    plan = parse_plan(plan_json([ssh_change()]))
    report = evaluate(plan, policy, today=TODAY)
    assert report.passed
    assert report.findings == []
    assert len(report.waived) == 1
    assert report.waived[0].reason == "break-glass bastion, SEC-9"


def test_expired_waiver_resurfaces_finding_and_raises_its_own():
    policy = Policy(
        waivers=(
            Waiver(
                "public-ingress",
                "aws_security_group.*",
                "old exception",
                dt.date(2026, 1, 1),
            ),
        )
    )
    plan = parse_plan(plan_json([ssh_change()]))
    report = evaluate(plan, policy, today=TODAY)
    assert not report.passed
    assert findings_for(report, "public-ingress")
    [expired] = findings_for(report, "waiver-expired")
    assert expired.severity is Severity.HIGH
    assert "2026-01-01" in expired.message


def test_waiver_glob_does_not_match_other_resources():
    policy = Policy(
        waivers=(
            Waiver(
                "public-ingress",
                "aws_security_group.alb",
                "public ALB",
                dt.date(2027, 1, 1),
            ),
        )
    )
    plan = parse_plan(plan_json([ssh_change()]))
    report = evaluate(plan, policy, today=TODAY)
    assert findings_for(report, "public-ingress")
    assert report.waived == []


# --- policy file ----------------------------------------------------------------


def test_policy_from_dict_full():
    policy = policy_from_dict(
        {
            "fail_on": "medium",
            "required_tags": ["Team"],
            "protected_types": ["aws_lambda_function"],
            "disabled_rules": ["missing-required-tags"],
            "severity_overrides": {"capacity-collapse": "critical"},
            "blast_radius": {"max_destructive": 2, "max_changed_ratio": 0.25},
            "waivers": [
                {
                    "rule": "public-ingress",
                    "address": "aws_security_group.alb",
                    "reason": "public ALB",
                    "expires": "2027-06-30",
                }
            ],
        }
    )
    assert policy.fail_on is Severity.MEDIUM
    assert policy.required_tags == ("Team",)
    assert "aws_lambda_function" in policy.protected_types
    assert "aws_db_instance" in policy.protected_types  # defaults kept
    assert policy.max_destructive == 2
    assert policy.waivers[0].expires == dt.date(2027, 6, 30)


@pytest.mark.parametrize(
    "document",
    [
        {"nope": 1},
        {"fail_on": "banana"},
        {"required_tags": "Owner"},
        {"blast_radius": {"max_changed_ratio": 2}},
        {"blast_radius": {"max_destructive": -1}},
        {"waivers": [{"rule": "public-ingress", "address": "x"}]},
        {
            "waivers": [
                {
                    "rule": "public-ingress",
                    "address": "x",
                    "reason": "r",
                    "expires": "next friday",
                }
            ]
        },
    ],
)
def test_policy_from_dict_rejects_invalid(document):
    with pytest.raises(PolicyError):
        policy_from_dict(document)


def test_unknown_rule_names_are_policy_errors():
    plan = parse_plan(plan_json([]))
    with pytest.raises(PolicyError):
        evaluate(plan, Policy(disabled_rules=frozenset({"no-such-rule"})))
    with pytest.raises(PolicyError):
        evaluate(
            plan,
            Policy(waivers=(Waiver("nope", "*", "r", dt.date(2027, 1, 1)),)),
        )


def test_disabled_rule_and_severity_override():
    report = run(
        [ssh_change()],
        policy=Policy(disabled_rules=frozenset({"public-ingress"})),
    )
    assert findings_for(report, "public-ingress") == []

    report = run(
        [ssh_change()],
        policy=Policy(
            severity_overrides={"public-ingress": Severity.LOW},
            fail_on=Severity.HIGH,
        ),
    )
    [finding] = findings_for(report, "public-ingress")
    assert finding.severity is Severity.LOW
    assert report.passed  # downgraded below fail_on


def test_example_policy_file_loads():
    policy = load_policy(EXAMPLES / "policy.toml")
    assert policy.fail_on is Severity.HIGH
    assert len(policy.waivers) == 1


def test_missing_policy_file_is_an_error(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "absent.toml")


# --- reports ---------------------------------------------------------------------


def risky_report():
    plan = parse_plan((EXAMPLES / "risky-plan.json").read_text())
    return evaluate(plan, Policy(), today=TODAY)


def test_reports_never_leak_secret_values():
    report = risky_report()
    for rendered in (
        render_text(report),
        render_json(report),
        render_markdown(report),
        render_sarif(report, "0.1.0"),
    ):
        assert "hunter2" not in rendered
        assert "AKIA-EXAMPLE" not in rendered


def test_json_report_shape():
    payload = json.loads(render_json(risky_report()))
    assert payload["summary"]["verdict"] == "fail"
    assert payload["summary"]["blocking"] >= 1
    assert payload["findings"][0]["severity"] == "critical"
    assert payload["findings"][0]["fingerprint"]


def test_markdown_report_has_table():
    rendered = render_markdown(risky_report())
    assert "terraform-plan-guard" in rendered
    assert "| Severity | Rule | Resource | Finding |" in rendered
    assert "aws_db_instance.legacy" in rendered


def test_sarif_report_shape():
    payload = json.loads(render_sarif(risky_report(), "0.1.0"))
    assert payload["version"] == "2.1.0"
    run_ = payload["runs"][0]
    assert run_["tool"]["driver"]["name"] == "terraform-plan-guard"
    assert run_["results"]
    first = run_["results"][0]
    assert first["level"] == "error"
    assert first["partialFingerprints"]["terraformPlanGuard/v1"]
    rule_ids = {r["id"] for r in run_["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run_["results"]} <= rule_ids


def test_safe_example_passes_with_no_findings():
    plan = parse_plan((EXAMPLES / "safe-plan.json").read_text())
    report = evaluate(plan, Policy(), today=TODAY)
    assert report.passed
    assert report.findings == []


# --- CLI -------------------------------------------------------------------------


def test_cli_exit_codes(capsys):
    assert main(["check", str(EXAMPLES / "safe-plan.json")]) == 0
    assert main(["check", str(EXAMPLES / "risky-plan.json")]) == 1
    assert main(["check", str(EXAMPLES / "absent.json")]) == 2
    capsys.readouterr()


def test_cli_invalid_plan_is_exit_2(tmp_path, capsys):
    bad = tmp_path / "plan.json"
    bad.write_text("{}")
    assert main(["check", str(bad)]) == 2
    assert "format_version" in capsys.readouterr().err


def test_cli_formats_and_output_file(tmp_path, capsys):
    out = tmp_path / "report.sarif"
    code = main(
        [
            "check",
            str(EXAMPLES / "risky-plan.json"),
            "--format",
            "sarif",
            "--output",
            str(out),
        ]
    )
    assert code == 1
    assert json.loads(out.read_text())["version"] == "2.1.0"

    assert (
        main(
            [
                "check",
                str(EXAMPLES / "safe-plan.json"),
                "--format",
                "json",
                "--policy",
                str(EXAMPLES / "policy.toml"),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["summary"]["verdict"] == "pass"


def test_cli_fail_on_override(capsys):
    # Risky plan still fails even at critical; safe plan passes at info.
    assert (
        main(
            [
                "check",
                str(EXAMPLES / "risky-plan.json"),
                "--fail-on",
                "critical",
            ]
        )
        == 1
    )
    assert main(["check", str(EXAMPLES / "safe-plan.json"), "--fail-on", "info"]) == 0
    capsys.readouterr()


def test_cli_rules_and_explain(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "public-ingress" in out and "blast-radius" in out
    assert main(["explain", "iam-wildcard"]) == 0
    assert "Wildcard" in capsys.readouterr().out
