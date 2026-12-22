# Architecture

```
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
                │
                ▼
  plan.py     parse + validate plan JSON 1.x
                │  Plan / ResourceChange (models.py)
                ▼
  rules.py    10 pure rule functions over (Plan, Policy) -> Finding
                │
                ▼
  engine.py   severity overrides -> waiver matching (expiry-aware)
                │  Report (active findings, waived findings, verdict)
                ▼
  report.py   text | JSON | Markdown (PR comment) | SARIF 2.1.0
  cli.py      exit 0 pass / 1 policy fail / 2 invalid run
```

## Design decisions

**Plan JSON, not HCL.** The plan is what `apply` will execute: variables
resolved, modules expanded, `for_each`/`count` instances materialised,
before/after per attribute, `replace_paths` naming the attribute that
forced a replacement. Source scanners cannot see any of that. The cost
is that computed (`after_unknown`) values are unknowable — rules skip
them instead of guessing.

**Standard library only.** A CI gate that needs a dependency tree is a
CI gate that breaks on a registry outage and needs its own supply-chain
review. `tomllib`, `json`, `argparse`, `dataclasses` and `fnmatch` cover
the whole tool. Python 3.11+ is the only requirement.

**Rules are pure functions.** Each rule takes `(Plan, Policy)` and yields
`Finding`s. No rule reads files, clocks or the network; the only clock
in the system is waiver expiry, injected into `evaluate(today=...)` so
tests are deterministic. Adding a rule is one function plus one
`@rule(...)` registration — the registry also feeds `rules`/`explain`
CLI output and SARIF rule metadata, so documentation cannot drift from
behaviour.

**Findings never carry secret values.** Terraform marks sensitive values
in parallel `before_sensitive`/`after_sensitive` trees. `diff.py`
redacts those subtrees, and rules report attribute names and shapes,
never values. A test asserts the example secrets appear in none of the
four report formats.

**Invalid input is exit 2, never a pass.** A plan that fails structural
validation (wrong format version, unknown actions, missing addresses)
or a policy with typos (unknown keys, unknown rule names, waiver without
reason/expiry) stops the run with a distinct exit code. The failure mode
of a safety gate must be loud.

**Waivers are data with a deadline.** Suppression requires rule +
address glob + reason + expiry. Expired waivers resurface the finding
and raise `waiver-expired`. This is the mechanism that keeps "temporary"
exceptions temporary.

**Only changed resources are judged.** No-ops and data sources never
fire rules. A legacy public bucket that nobody touches does not block
an unrelated apply; the apply that touches it gets judged. (A separate
scheduled audit over full state would be the complement, out of scope
here.)

## Policy reference

```toml
fail_on = "high"                       # info|low|medium|high|critical
required_tags = ["Environment", "Owner"]
protected_types = ["aws_lambda_function"]  # added to the built-in list
disabled_rules = ["missing-required-tags"]

[severity_overrides]
capacity-collapse = "critical"

[blast_radius]
max_destructive = 5          # destroys + replacements in one plan
max_changed_ratio = 0.5      # share of resources changing
min_resources_for_ratio = 10 # ratio only judged on stacks at least this big
max_same_type_updates = 20   # mass update of one resource type

[[waivers]]
rule = "public-ingress"
address = "aws_security_group.alb"   # fnmatch glob on the address
reason = "Public ALB listener; WAF in front, reviewed in SEC-123"
expires = 2027-06-30
approved_by = "platform-team"
```

## Testing strategy

- Fixture plans are built in code (`tests/conftest.py`) so each rule is
  tested with the smallest plan that exercises it, positive and negative.
- The shipped `examples/safe-plan.json` must pass with zero findings and
  `examples/risky-plan.json` must fail; both run in CI as smoke tests
  asserting the exit codes.
- Report tests assert SARIF/JSON shape and that secret values from the
  risky example appear in no output format.
- Waiver tests inject `today`, covering active, expired and
  non-matching-glob cases.
