#!/usr/bin/env bash
# Reproducible demo: guard a safe plan (passes, apply step runs) and a
# risky plan (blocked, apply step never runs). Uses the committed plan
# JSON in demo/plans/ so it works without Terraform or AWS. To
# regenerate those plans from demo/terraform-*/ see demo/README.md.
set -u
cd "$(dirname "$0")/.."
GUARD="python3 -m terraform_plan_guard"
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p demo/reports

echo "== safe plan =="
$GUARD check demo/plans/safe-plan.json --format markdown \
  --output demo/reports/safe-report.md
safe_code=$?
cat demo/reports/safe-report.md
if [ "$safe_code" -eq 0 ]; then
  echo "APPLY STEP WOULD RUN (guard passed)"
else
  echo "APPLY STEP BLOCKED (exit $safe_code)"
fi

echo
echo "== risky plan =="
$GUARD check demo/plans/risky-plan.json --format markdown \
  --output demo/reports/risky-report.md
risky_code=$?
$GUARD check demo/plans/risky-plan.json --format sarif \
  --output demo/reports/risky-report.sarif
cat demo/reports/risky-report.md
if [ "$risky_code" -eq 0 ]; then
  echo "APPLY STEP WOULD RUN (guard passed)"
else
  echo "APPLY STEP BLOCKED (exit $risky_code) -- terraform apply never runs"
fi

# Demo succeeds when safe passes and risky is blocked.
[ "$safe_code" -eq 0 ] && [ "$risky_code" -eq 1 ]
