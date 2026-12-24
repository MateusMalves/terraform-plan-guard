# Demo

Two small Terraform configurations and the guard's verdict on each:

| | Config | Plan | Expected |
|---|---|---|---|
| Safe | `terraform-safe/` — private SG, private bucket + public-access block, scoped IAM | `plans/safe-plan.json` | **PASS**, exit 0, apply step runs |
| Risky | `terraform-risky/` — SSH open to the world, public DB without encryption/deletion protection/backups, disabled S3 public-access block, IAM `*` on `*` | `plans/risky-plan.json` | **FAIL**, exit 1, apply step never runs |

Run it (no Terraform or AWS needed, uses the committed plan JSON):

```bash
bash demo/run_demo.sh
```

Generated reports land in `reports/` (`safe-report.md`,
`risky-report.md`, `risky-report.sarif`) and are committed so you can
read the expected output without running anything.

Regenerate the plan JSON from the Terraform configs (offline; fake
variable credentials + provider skip flags, no AWS account):

```bash
export TF_VAR_aws_access_key=fake TF_VAR_aws_secret_key=fake
for env in safe risky; do
  (cd demo/terraform-$env && terraform init -input=false \
    && terraform plan -input=false -out=tfplan \
    && terraform show -json tfplan > ../plans/$env-plan.json)
done
```

The pipeline shape being proved is the same one in
`examples/github-actions.yml` / `examples/gitlab-ci.yml`:
`terraform plan` → `terraform show -json` → guard → apply only on
exit 0. Exit 1 means blocking findings; exit 2 means the run itself
was invalid (bad plan/policy) and must also stop the pipeline.
