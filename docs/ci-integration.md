# CI integration

The gate runs after `terraform plan` and before `terraform apply`, in
the same job that holds cloud credentials (the guard itself needs none —
it only reads the plan file). Example GitHub Actions workflow for a
repository that manages infrastructure:

```yaml
name: terraform
on:
  pull_request:
    paths: ["infra/**"]

permissions:
  contents: read
  pull-requests: write      # PR comment
  security-events: write    # SARIF upload
  id-token: write           # OIDC federation to AWS

jobs:
  plan-and-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/terraform-plan
          aws-region: us-east-1

      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false

      - name: Terraform plan
        working-directory: infra
        run: |
          terraform init -input=false
          terraform plan -input=false -out=tfplan
          terraform show -json tfplan > plan.json

      - name: Install terraform-plan-guard
        run: pipx install git+https://github.com/MateusMalves/terraform-plan-guard

      - name: Guard the plan (SARIF for code scanning)
        id: guard
        working-directory: infra
        run: |
          set +e
          terraform-plan-guard check plan.json \
            --policy policy.toml --format sarif --output guard.sarif
          echo "exit_code=$?" >> "$GITHUB_OUTPUT"
          terraform-plan-guard check plan.json \
            --policy policy.toml --format markdown --output guard.md
          cat guard.md >> "$GITHUB_STEP_SUMMARY"

      - name: Comment the report on the PR
        if: always()
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh pr comment "${{ github.event.pull_request.number }}" \
            --body-file infra/guard.md

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: infra/guard.sarif

      - name: Fail when the guard fails
        if: steps.guard.outputs.exit_code != '0'
        run: |
          echo "terraform-plan-guard blocked this plan (see summary/SARIF)."
          exit 1
```

Notes:

- The guard's exit code is captured instead of failing the step
  immediately, so the SARIF upload and the summary always happen; the
  final step turns a blocking verdict into a red check. Exit `2`
  (invalid plan/policy) also fails the job — a broken gate is not a
  green gate.
- `plan.json` can contain sensitive values. Do not upload it as a build
  artifact; the guard's reports are redacted and safe to publish.
- For `apply` on merge, run the same guard against the saved plan file
  (`terraform apply tfplan`) rather than re-planning, so what was
  reviewed is exactly what ships.

Copyable versions: [`examples/github-actions.yml`](../examples/github-actions.yml)
and [`examples/gitlab-ci.yml`](../examples/gitlab-ci.yml) (GitLab: the
guard job is a `needs` dependency of apply, so a blocking verdict
prevents apply from starting). Locally, the same gate is one line:

```bash
terraform show -json tfplan > plan.json
terraform-plan-guard check plan.json --policy policy.toml && terraform apply tfplan
```
