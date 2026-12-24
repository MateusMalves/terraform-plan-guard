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
| `encryption-disabled` | Explicit `false` on encryption-at-rest attributes (RDS, EBS, EFS, ElastiCache, Redshift, DocDB, Neptune) is high, turning encryption **off** is critical, and absent on create is low (provider default decides — absence, unknown and explicit false are distinguished). |
| `backup-and-deletion-protection` | RDS `backup_retention_period = 0`, `deletion_protection = false`, `skip_final_snapshot = true`. |
| `iam-wildcard` | IAM policy documents in the plan with `Allow` + `Action: "*"`/`"service:*"` on `Resource: "*"`, and trust policies with `Principal: "*"`. Scoped resources and `Deny` statements are not flagged. |
| `missing-required-tags` | Taggable resources without the required tags (default `Environment`, `Owner`; `tags` and provider `default_tags` via `tags_all` are merged). |
| `capacity-collapse` | ASG `desired_capacity` / ECS `desired_count` dropping to 0 (high) or by ≥ 50% in one apply (medium). |
| `plaintext-secret` | Outputs/variables named like a secret but not marked `sensitive`, literal secret-looking attributes, static provider credentials hard-coded in the configuration. |
| `blast-radius` | Too many destroys/replacements at once, a large share of the stack changing, or a mass update of one type — the signature of a provider/module bump or a shared-variable flip. |
| `unknown-security-value` | Security-relevant attribute is `after_unknown` at plan time (computed), so safety cannot be proved. High by default, so it blocks at the default `fail_on = high` gate — unknown is never treated as safe. Downgrade with a `severity_overrides` entry if your pipeline reviews unknowns another way. |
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

Expiry is **inclusive**: the waiver is valid through the whole expiry date (local date of the machine running the guard; `--today` overrides for audits) and stops suppressing from the next day. When the date passes, the finding resurfaces and a `waiver-expired`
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

## Exit codes and severities

Exit codes are the CI contract:

| Exit | Meaning | Pipeline should |
|---|---|---|
| `0` | Policy passes (no finding at/above `fail_on`) | Continue to apply |
| `1` | Blocking findings at/above `fail_on` | Stop; fix or waive with expiry |
| `2` | The run itself is invalid: unreadable/malformed plan JSON, malformed `configuration.provider_config`, bad policy file, bad usage | Stop; a broken gate never looks like a green gate |

Severities, lowest to highest: `info` < `low` < `medium` < `high` <
`critical`. `fail_on` (default `high`) sets the blocking threshold, so
medium/low findings are reported without failing CI unless you lower
it. Note `unknown-security-value` is high by default: a plan whose
security attributes are computed (`after_unknown`) fails the default
gate until the values are known at plan time, waived with expiry, or
explicitly downgraded in policy:

```toml
[severity_overrides]
unknown-security-value = "medium"   # report unknowns, do not block
```

`--fail-on critical` likewise reports unknowns without blocking.

Policy is a small TOML file (`fail_on`, `required_tags`,
`protected_types`, `disabled_rules`, `severity_overrides`,
`blast_radius` thresholds, `waivers`). See
[`examples/policy.toml`](examples/policy.toml) and
[`docs/architecture.md`](docs/architecture.md). Complete integrations are in [`docs/ci-integration.md`](docs/ci-integration.md)
and copyable examples under [`examples/`](examples/): GitHub Actions
in two halves — PR validation (plan → guard → sticky PR comment +
Step Summary + SARIF upload, never applies) and apply on merge
(regenerate plan on `main` → guard again → apply that exact plan,
behind a protected environment) — GitLab CI (guard job gates apply; plan JSON is generated inside the
guard job and never published as an artifact — plans can contain
sensitive values) and local use below. A reproducible
safe-vs-risky demo lives in [`demo/`](demo/).

Try it without Terraform:

```bash
PYTHONPATH=src python3 -m terraform_plan_guard check examples/safe-plan.json   # PASS, exit 0
PYTHONPATH=src python3 -m terraform_plan_guard check examples/risky-plan.json  # FAIL, exit 1
```

## Install / run

```bash
pip install git+https://github.com/MateusMalves/terraform-plan-guard
# or from a checkout: pip install .  /  pipx install .
terraform-plan-guard --version
docker build -t terraform-plan-guard .
docker run --rm -v "$PWD:/work" terraform-plan-guard check /work/plan.json
```

Releases follow semantic versioning; see [`CHANGELOG.md`](CHANGELOG.md)
(current: 0.3.1).

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pytest -q
```

## Status — implemented, tested, planned

**Implemented and tested**: plan JSON 1.x parsing with structural
validation (including the official `provider_config` map shape), the
12 rules above, TOML policy with severity overrides and expiring
waivers, text/JSON/Markdown/SARIF reports, sensitive-value redaction,
CLI exit-code contract, example plans, demo, Dockerfile. Unit tests run
in CI on Python 3.11/3.12; real-Terraform integration tests
(`tests/integration/`, offline plans, no AWS account) run in CI against
two Terraform versions.

**Known limitations, by design or by format:**

- Rules are AWS-shaped today (the resource types I operate). The engine
  is provider-agnostic; GCP/Azure rules are planned, not present.
- Only values known at plan time can be judged. Security-relevant
  attributes that are `after_unknown` (computed) raise
  `unknown-security-value` instead of being silently skipped or
  guessed; IAM documents rendered from not-yet-known data sources are
  covered by that same visibility finding.
- `lifecycle { prevent_destroy }` is not exposed in plan JSON, so the
  tool cannot see it; protected types + waivers are the substitute.
- It evaluates one plan. Cross-stack dependencies (this plan deletes
  what another stack reads) are out of scope.
- Not a replacement for source scanners or `terraform validate`: it is
  the apply-time gate, they are the authoring-time checks.

**Planned:** GCP/Azure rule packs, `terraform plan` binary invocation
helper, baseline mode (only new findings vs a stored report), and a
published GitHub Action wrapper.
