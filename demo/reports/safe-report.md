## terraform-plan-guard

**Verdict:** ✅ pass (fail on ≥ high) · **Changed:** 4/4 resources · **Findings:** 3 (0 blocking) · **Waived:** 0

| Severity | Rule | Resource | Finding |
|---|---|---|---|
| medium | `unknown-security-value` | `aws_s3_bucket.data` | acl is unknown at plan time (after_unknown); the guard cannot prove it safe |
| medium | `plaintext-secret` | `var.aws_access_key` | variable name looks like a secret but is not marked sensitive |
| medium | `plaintext-secret` | `var.aws_secret_key` | variable name looks like a secret but is not marked sensitive |
