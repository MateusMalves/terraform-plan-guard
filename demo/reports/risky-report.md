## terraform-plan-guard

**Verdict:** ❌ fail (fail on ≥ high) · **Changed:** 5/5 resources · **Findings:** 11 (6 blocking) · **Waived:** 0

| Severity | Rule | Resource | Finding |
|---|---|---|---|
| critical | `public-exposure` | `aws_db_instance.main` | database is publicly_accessible |
| critical | `iam-wildcard` | `aws_iam_policy.admin` | policy allows * on Resource "*" |
| critical | `public-ingress` | `aws_security_group.ssh` | ingress 22-22/tcp open to 0.0.0.0/0 exposes 22 (SSH) |
| high | `backup-and-deletion-protection` | `aws_db_instance.main` | backup_retention_period is 0 (automated backups disabled) |
| high | `encryption-disabled` | `aws_db_instance.main` | storage_encrypted is false |
| high | `public-exposure` | `aws_s3_bucket_public_access_block.public` | S3 public access block disabled: block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets |
| medium | `backup-and-deletion-protection` | `aws_db_instance.main` | deletion_protection is false |
| medium | `backup-and-deletion-protection` | `aws_db_instance.main` | skip_final_snapshot is true (destroy leaves no final snapshot) |
| medium | `unknown-security-value` | `aws_s3_bucket.public` | acl is unknown at plan time (after_unknown); the guard cannot prove it safe |
| medium | `plaintext-secret` | `var.aws_access_key` | variable name looks like a secret but is not marked sensitive |
| medium | `plaintext-secret` | `var.aws_secret_key` | variable name looks like a secret but is not marked sensitive |
