"""Sticky PR comment script: create once, PATCH afterwards (fake gh)."""

import os
import stat
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "examples" / "sticky-pr-comment.sh"

FAKE_GH = """#!/usr/bin/env bash
echo "$@" >> "$GH_LOG"
if [ "$1" = "api" ] && [ "$2" != "--method" ]; then
  # list comments: emit the id the test planted, if any
  if [ -n "${FAKE_EXISTING_ID:-}" ]; then echo "$FAKE_EXISTING_ID"; fi
fi
exit 0
"""


def _run(tmp_path, existing_id=""):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh = fake_bin / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
    report = tmp_path / "guard.md"
    report.write_text("## terraform-plan-guard\n\nPASS\n")
    log = tmp_path / "gh.log"
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "GH_LOG": str(log),
        "GITHUB_REPOSITORY": "owner/infra",
        "FAKE_EXISTING_ID": existing_id,
    }
    result = subprocess.run(
        ["bash", str(SCRIPT), "42", str(report)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return log.read_text(), result.stdout


def test_creates_comment_when_none_exists(tmp_path):
    log, out = _run(tmp_path)
    assert "issues/42/comments" in log
    assert "--method POST" in log
    assert "PATCH" not in log
    assert "Created" in out


def test_patches_existing_sticky_comment(tmp_path):
    log, out = _run(tmp_path, existing_id="987654")
    assert "--method PATCH" in log
    assert "issues/comments/987654" in log
    assert "--method POST" not in log
    assert "Updated" in out
