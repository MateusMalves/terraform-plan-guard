#!/usr/bin/env bash
# Sticky PR comment for terraform-plan-guard reports.
#
# Updates the previous guard comment instead of stacking a new one on
# every push: the body carries a hidden HTML marker, we look for an
# existing comment containing it, PATCH it when found, create otherwise.
#
# Usage: sticky-pr-comment.sh <pr-number> <report.md>
# Env:   GH_TOKEN (needs pull-requests: write), GITHUB_REPOSITORY (owner/repo)
set -euo pipefail

PR_NUMBER="${1:?usage: sticky-pr-comment.sh <pr-number> <report.md>}"
REPORT_FILE="${2:?usage: sticky-pr-comment.sh <pr-number> <report.md>}"
REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set (owner/repo)}"
MARKER="<!-- terraform-plan-guard -->"

BODY_FILE="$(mktemp)"
trap 'rm -f "$BODY_FILE"' EXIT
{
  echo "$MARKER"
  cat "$REPORT_FILE"
} >"$BODY_FILE"

# Find an existing comment carrying our marker (first match wins).
EXISTING_ID="$(
  gh api "repos/${REPO}/issues/${PR_NUMBER}/comments" --paginate \
    --jq ".[] | select(.body | contains(\"${MARKER}\")) | .id" \
    | head -n 1
)"

if [ -n "$EXISTING_ID" ]; then
  gh api --method PATCH \
    "repos/${REPO}/issues/comments/${EXISTING_ID}" \
    -F "body=@${BODY_FILE}" >/dev/null
  echo "Updated sticky terraform-plan-guard comment ${EXISTING_ID}."
else
  gh api --method POST \
    "repos/${REPO}/issues/${PR_NUMBER}/comments" \
    -F "body=@${BODY_FILE}" >/dev/null
  echo "Created sticky terraform-plan-guard comment."
fi
