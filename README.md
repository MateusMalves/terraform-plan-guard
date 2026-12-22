# terraform-plan-guard

A policy gate for Terraform plans, evaluated **before** `terraform apply`
from the machine-readable plan (`terraform show -json <planfile>`).

Static scanners (Checkov, tfsec, Terrascan) read your `.tf` source. They
cannot see what a specific plan is about to do: that this apply replaces
the production database because `engine_version` changed, that a variable
default just scaled the ASG to zero, or that 8 of 10 resources churn
because a module version moved. This tool reads the plan itself — the
exact before/after the apply will execute — and fails CI when the plan
crosses policy.

Pure Python standard library at runtime (3.11+), zero dependencies, no
AWS calls, no state access, no cost. It never prints secret values:
sensitive attributes are redacted and findings carry no raw values.

## What it checks

| Rule | Fires when |
|---|---|
| `destructive-change` | Delete/replace of a resource. Protected types (RDS, S3, KMS, VPC, EKS, DynamoDB, …) are critical; replace paths from the plan show which attribute forced the replacement, and destroy-then-create vs create-before-destroy is called out. |
| `public-ingress` | Security-group ingress from `0.0.0.0/0` / `::/0` (all three AWS SG resource shapes). Critical when the port range covers SSH, RDP, PostgreSQL, MySQL, Redis, MongoDB, OpenSearch, Memcached or the Docker daemon. |
| `public-exposure` | RDS `publicly_accessible`, public S3 ACLs, disabled S3 public-access blocks, EKS public API endpoint open to the world. |
| `encryption-disabled` | Explicit `false` on encryption-at-rest attributes (RDS, EBS, EFS, ElastiCache, Redshift, DocDB, Neptune). Turning encryption **off** is critical. |
| `backup-and-deletion-protection` | RDS `backup_retention_period = 0`, `deletion_protection = false`, `skip_final_snapshot = true`. |
| `iam-wildcard` | IAM policy documents in the plan with `Allow` + `Action: "*"`/`"service:*"` on `Resource: "*"`, and trust policies with `Principal: "*"`. Scoped resources and `Deny` statements are not flagged. |
| `missing-required-tags` | Taggable resources without the required tags (default `Environment`, `Owner`; `tags` and provider `default_tags` via `tags_all` are merged). |
| `capacity-collapse` | ASG `desired_capacity` / ECS `desired_count` dropping to 0 (high) or by ≥ 50% in one apply (medium). |
| `plaintext-secret` | Outputs/variables named like a secret but not marked `sensitive`, literal secret-looking attributes, static provider credentials hard-coded in the configuration. |
| `blast-radius` | Too many destroys/replacements at once, a large share of the stack changing, or a mass update of one type — the signature of a provider/module bump or a shared-variable flip. |
| `waiver-expired` | A waiver past its expiry date: the suppressed finding comes back and the stale exception is flagged. |

Rules only fire on resources the plan actually changes — no-ops and data
sources are ignored, so a legacy resource nobody touches does not block
unrelated work.

## Waivers expire on purpose

Every real platform has a public ALB. Instead of disabling a rule
globally, a waiver suppresses one rule for one address glob, with a
reason and an **expiry date**:

```toml
[[waivers]]
rule = "public-ingress"
address = "aws_security_group.alb"
reason = "Public ALB listener; WAF in front, reviewed in SEC-123"
expires = 2027-06-30
approved_by = "platform-team"
```

When the date passes, the finding resurfaces and a `waiver-expired`
finding fails the gate until someone fixes the resource or renews the
exception with a fresh review. Exceptions cannot silently become
permanent.

## Usage

```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json

terraform-plan-guard check plan.json                    # text report
terraform-plan-guard check plan.json --policy policy.toml
terraform-plan-guard check plan.json --format markdown  # PR comment
terraform-plan-guard check plan.json --format sarif --output results.sarif
terraform-plan-guard rules                              # list rules
terraform-plan-guard explain iam-wildcard
```

Exit codes are the CI contract: `0` policy passes, `1` blocking
findings, `2` the run itself is invalid (unparseable plan, bad policy) —
a broken gate never looks like a green gate.

Policy is a small TOML file (`fail_on`, `required_tags`,
`protected_types`, `disabled_rules`, `severity_overrides`,
`blast_radius` thresholds, `waivers`). See
[`examples/policy.toml`](examples/policy.toml) and
[`docs/architecture.md`](docs/architecture.md). A complete GitHub Actions
integration (plan → guard → SARIF upload + PR comment) is in
[`docs/ci-integration.md`](docs/ci-integration.md).

Try it without Terraform:

```bash
PYTHONPATH=src python3 -m terraform_plan_guard check examples/safe-plan.json   # PASS, exit 0
PYTHONPATH=src python3 -m terraform_plan_guard check examples/risky-plan.json  # FAIL, exit 1
```

## Install / run

```bash
pip install .            # or: pipx install .
docker build -t terraform-plan-guard .
docker run --rm -v "$PWD:/work" terraform-plan-guard check /work/plan.json
```

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pytest -q
```

## Status — implemented, tested, planned

**Implemented and tested** (64 tests, CI on Python 3.11/3.12): plan JSON
1.x parsing with structural validation, the 11 rules above, TOML policy
with severity overrides and expiring waivers, text/JSON/Markdown/SARIF
reports, sensitive-value redaction, CLI exit-code contract, example
plans, Dockerfile.

**Known limitations, by design or by format:**

- Rules are AWS-shaped today (the resource types I operate). The engine
  is provider-agnostic; GCP/Azure rules are planned, not present.
- Only values known at plan time can be judged. Attributes that are
  `after_unknown` (computed) and IAM documents rendered from data
  sources that are not yet known are skipped, never guessed.
- `lifecycle { prevent_destroy }` is not exposed in plan JSON, so the
  tool cannot see it; protected types + waivers are the substitute.
- It evaluates one plan. Cross-stack dependencies (this plan deletes
  what another stack reads) are out of scope.
- Not a replacement for source scanners or `terraform validate`: it is
  the apply-time gate, they are the authoring-time checks.

**Planned:** GCP/Azure rule packs, `terraform plan` binary invocation
helper, baseline mode (only new findings vs a stored report), and a
published GitHub Action wrapper.
