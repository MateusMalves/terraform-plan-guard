"""Command line interface.

Exit codes are the contract with CI:
``0`` policy passes, ``1`` policy fails (blocking findings),
``2`` the run itself is invalid (bad plan, bad policy, bad usage).
"""

from __future__ import annotations

import argparse
import datetime as _dt
import sys
from pathlib import Path

from . import __version__
from .engine import evaluate
from .models import Severity
from .plan import PlanError, parse_plan
from .policy import PolicyError, load_policy
from .report import render_json, render_markdown, render_sarif, render_text
from .rules import RULES

_FORMATS = ("text", "json", "markdown", "sarif")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="terraform-plan-guard",
        description="Gate a Terraform plan on safety policy before apply. "
        "Input is the JSON from `terraform show -json <planfile>`.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="evaluate a plan against policy")
    check.add_argument("plan", help="plan JSON file, or - for stdin")
    check.add_argument("--policy", help="policy TOML file (defaults apply otherwise)")
    check.add_argument("--format", choices=_FORMATS, default="text")
    check.add_argument(
        "--fail-on",
        choices=[s.label for s in Severity],
        help="override policy fail_on severity",
    )
    check.add_argument("--output", help="write the report here instead of stdout")
    check.add_argument(
        "--today",
        help="evaluate waiver expiry as of this ISO date (testing/audits)",
    )

    sub.add_parser("rules", help="list the available rules")
    explain = sub.add_parser("explain", help="describe one rule in detail")
    explain.add_argument("rule_id", choices=sorted(RULES))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        for rule_id in sorted(RULES):
            print(f"{rule_id:<32} {RULES[rule_id].title}")
        return 0
    if args.command == "explain":
        rule = RULES[args.rule_id]
        print(f"{rule.rule_id} — {rule.title}\n\n{rule.description}")
        return 0

    try:
        policy = load_policy(args.policy)
        if args.fail_on:
            policy.fail_on = Severity.parse(args.fail_on)
        today = _dt.date.fromisoformat(args.today) if args.today else None
    except (PolicyError, ValueError) as exc:
        print(f"terraform-plan-guard: {exc}", file=sys.stderr)
        return 2

    if args.plan == "-":
        raw, source_name = sys.stdin.read(), "stdin"
    else:
        try:
            raw = Path(args.plan).read_text(encoding="utf-8")
        except OSError as exc:
            print(
                f"terraform-plan-guard: cannot read plan file {args.plan}: {exc}",
                file=sys.stderr,
            )
            return 2
        source_name = args.plan

    try:
        plan = parse_plan(raw, source_name=source_name)
        report = evaluate(plan, policy, today=today)
    except (PlanError, PolicyError) as exc:
        print(f"terraform-plan-guard: {exc}", file=sys.stderr)
        return 2

    rendered = {
        "text": render_text,
        "json": render_json,
        "markdown": render_markdown,
        "sarif": lambda r: render_sarif(r, __version__),
    }[args.format](report)

    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(
                f"terraform-plan-guard: cannot write output: {exc}",
                file=sys.stderr,
            )
            return 2
    else:
        sys.stdout.write(rendered)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
