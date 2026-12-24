"""Real-Terraform integration: init/plan/show -json -> guard.

Skipped when no terraform binary is on PATH (unit CI). The dedicated CI
job runs this against two Terraform versions. Plans are fully offline:
fake variable credentials + provider skip flags, no AWS account, no
apply against AWS. The apply-gate test proves the guard's exit code
stops a pipeline step from running.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent
TERRAFORM = shutil.which("terraform")

pytestmark = pytest.mark.skipif(
    TERRAFORM is None, reason="terraform binary not on PATH"
)

ENV = {
    **os.environ,
    "TF_IN_AUTOMATION": "1",
    "TF_VAR_aws_access_key": "fake-offline-key",
    "TF_VAR_aws_secret_key": "fake-offline-secret",
    "AWS_EC2_METADATA_DISABLED": "true",
    # Shared plugin cache: the AWS provider is ~600MB; downloading it
    # per scenario is slow and can exhaust small tmpfs mounts.
    "TF_PLUGIN_CACHE_DIR": str(HERE.parents[1] / ".tf-plugin-cache"),
}


def _plan_json(workdir: Path, extra=()) -> dict:
    subprocess.run(
        [TERRAFORM, "init", "-input=false", "-no-color"],
        cwd=workdir,
        env=ENV,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [TERRAFORM, "plan", "-input=false", "-no-color", "-out=tfplan", *extra],
        cwd=workdir,
        env=ENV,
        check=True,
        capture_output=True,
        text=True,
    )
    out = subprocess.run(
        [TERRAFORM, "show", "-json", "tfplan"],
        cwd=workdir,
        env=ENV,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(out.stdout)


def _guard(plan: dict, workdir: Path) -> subprocess.CompletedProcess:
    plan_file = workdir / "plan.json"
    plan_file.write_text(json.dumps(plan))
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "terraform_plan_guard",
            "check",
            str(plan_file),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(HERE.parents[1] / "src")},
    )


@pytest.fixture(scope="module")
def safe_plan(tmp_path_factory):
    work = tmp_path_factory.mktemp("safe")
    shutil.copy(HERE / "safe" / "main.tf", work / "main.tf")
    return work, _plan_json(work)


@pytest.fixture(scope="module")
def risky_plan(tmp_path_factory):
    work = tmp_path_factory.mktemp("risky")
    shutil.copy(HERE / "risky" / "main.tf", work / "main.tf")
    return work, _plan_json(work)


def test_real_plan_provider_config_is_official_map(safe_plan):
    _work, plan = safe_plan
    provider_config = plan["configuration"]["provider_config"]
    assert isinstance(provider_config, dict)  # official shape, not a list
    assert "aws" in provider_config


def test_safe_real_plan_passes(safe_plan):
    work, plan = safe_plan
    result = _guard(plan, work)
    assert result.returncode == 0, result.stdout + result.stderr


def test_risky_real_plan_blocked_with_expected_rules(risky_plan):
    work, plan = risky_plan
    result = _guard(plan, work)
    assert result.returncode == 1
    rules = {f["rule"] for f in json.loads(result.stdout)["findings"]}
    assert {
        "public-ingress",  # SSH open to 0.0.0.0/0
        "public-exposure",  # public DB + disabled S3 access block
        "encryption-disabled",  # storage_encrypted = false
        "backup-and-deletion-protection",
        "iam-wildcard",  # Action * on Resource *
    } <= rules


def test_destructive_real_plan_blocked(tmp_path):
    shutil.copy(HERE / "destructive" / "main.tf", tmp_path / "main.tf")
    shutil.copy(
        HERE / "destructive" / "terraform.tfstate",
        tmp_path / "terraform.tfstate",
    )
    plan = _plan_json(tmp_path, extra=("-refresh=false",))
    result = _guard(plan, tmp_path)
    assert result.returncode == 1
    findings = json.loads(result.stdout)["findings"]
    assert any(
        f["rule"] == "destructive-change" and f["severity"] == "critical"
        for f in findings
    )


def test_guard_blocks_apply_step(safe_plan, risky_plan, tmp_path):
    """End-to-end gate: apply marker only appears when the guard passes."""
    for (work, plan), should_apply in ((safe_plan, True), (risky_plan, False)):
        marker = tmp_path / f"applied-{should_apply}.marker"
        plan_file = work / "plan.json"
        plan_file.write_text(json.dumps(plan))
        script = (
            f'"{sys.executable}" -m terraform_plan_guard check '
            f'"{plan_file}" && touch "{marker}"'
        )
        subprocess.run(
            ["bash", "-c", script],
            env={**os.environ, "PYTHONPATH": str(HERE.parents[1] / "src")},
            capture_output=True,
            text=True,
        )
        assert marker.exists() is should_apply
