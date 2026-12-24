"""Policy rules evaluated against a parsed Terraform plan.

Each rule is a small pure function over the plan plus the policy.  Rules
only fire on resources the plan actually changes (create/update/replace),
never on no-ops or data sources, and evidence strings never contain
sensitive values.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from .models import Finding, Plan, ResourceChange, Severity
from .policy import Policy

RuleFn = Callable[[Plan, Policy], Iterable[Finding]]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    description: str
    fn: RuleFn


RULES: dict[str, Rule] = {}


def rule(rule_id: str, title: str, description: str) -> Callable[[RuleFn], RuleFn]:
    def decorator(fn: RuleFn) -> RuleFn:
        RULES[rule_id] = Rule(rule_id, title, description, fn)
        return fn

    return decorator


def _changed(plan: Plan) -> list[ResourceChange]:
    return plan.changed_resources


def _upserts(plan: Plan) -> list[ResourceChange]:
    """Creates, updates and replacements — resources that will exist after."""
    return [c for c in _changed(plan) if not c.is_delete]


# ---------------------------------------------------------------------------
# Destructive changes
# ---------------------------------------------------------------------------


@rule(
    "destructive-change",
    "Delete or replace of a resource",
    "Deleting or replacing stateful/protected resource types (databases, "
    "buckets, KMS keys, VPCs...) is critical; other deletes are high and "
    "other replacements medium. Replace paths from the plan are reported "
    "so reviewers see which attribute forced the replacement.",
)
def destructive_change(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for change in _changed(plan):
        protected = change.type in policy.protected_types
        if change.is_delete:
            severity = Severity.CRITICAL if protected else Severity.HIGH
            yield Finding(
                "destructive-change",
                severity,
                change.address,
                f"{'protected ' if protected else ''}resource will be destroyed",
                remediation="Confirm the data is migrated/backed up, or use "
                "`terraform state mv` / a moved block if this is a rename.",
            )
        elif change.is_replace:
            severity = Severity.CRITICAL if protected else Severity.MEDIUM
            paths = ", ".join(
                ".".join(str(p) for p in path)
                for path in change.replace_paths
                if isinstance(path, list)
            )
            order = (
                "create-before-destroy"
                if change.create_before_destroy
                else "destroy-then-create (downtime window)"
            )
            yield Finding(
                "destructive-change",
                severity,
                change.address,
                f"resource will be replaced ({order})"
                + (f"; forced by: {paths}" if paths else ""),
                remediation="Check whether the forcing attribute can be "
                "changed in place, and confirm backups before applying.",
            )


# ---------------------------------------------------------------------------
# Network exposure
# ---------------------------------------------------------------------------

_SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    5432: "PostgreSQL",
    3306: "MySQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "OpenSearch/Elasticsearch",
    11211: "Memcached",
    2375: "Docker daemon",
}
_WORLD_CIDRS = {"0.0.0.0/0", "::/0"}


def _ingress_rules(change: ResourceChange) -> list[dict[str, Any]]:
    """Normalise the three AWS security-group shapes into one dict form."""
    rules: list[dict[str, Any]] = []
    after = change.after if isinstance(change.after, dict) else {}
    if change.type == "aws_security_group":
        for block in after.get("ingress") or []:
            if isinstance(block, dict):
                rules.append(
                    {
                        "from_port": block.get("from_port"),
                        "to_port": block.get("to_port"),
                        "protocol": block.get("protocol"),
                        "cidrs": list(block.get("cidr_blocks") or [])
                        + list(block.get("ipv6_cidr_blocks") or []),
                    }
                )
    elif change.type == "aws_security_group_rule":
        if after.get("type") == "ingress":
            rules.append(
                {
                    "from_port": after.get("from_port"),
                    "to_port": after.get("to_port"),
                    "protocol": after.get("protocol"),
                    "cidrs": list(after.get("cidr_blocks") or [])
                    + list(after.get("ipv6_cidr_blocks") or []),
                }
            )
    elif change.type == "aws_vpc_security_group_ingress_rule":
        cidrs = [c for c in (after.get("cidr_ipv4"), after.get("cidr_ipv6")) if c]
        rules.append(
            {
                "from_port": after.get("from_port"),
                "to_port": after.get("to_port"),
                "protocol": after.get("ip_protocol"),
                "cidrs": cidrs,
            }
        )
    return rules


def _exposed_sensitive_ports(rule_dict: dict[str, Any]) -> list[int]:
    protocol = str(rule_dict.get("protocol", "")).lower()
    if protocol in {"-1", "all"}:
        return sorted(_SENSITIVE_PORTS)
    if protocol not in {"tcp", "6", "udp", "17", ""}:
        return []
    from_port, to_port = rule_dict.get("from_port"), rule_dict.get("to_port")
    if not isinstance(from_port, int) or not isinstance(to_port, int):
        return []
    if from_port == 0 and to_port == 0 and protocol in {"tcp", "udp"}:
        return []
    return [p for p in sorted(_SENSITIVE_PORTS) if from_port <= p <= to_port]


@rule(
    "public-ingress",
    "Security group open to the internet",
    "Ingress from 0.0.0.0/0 or ::/0. Critical when the port range covers "
    "SSH/RDP/database/cache ports, high otherwise (public 80/443 should be "
    "waived explicitly per resource so the exception stays visible).",
)
def public_ingress(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for change in _upserts(plan):
        for rule_dict in _ingress_rules(change):
            world = [c for c in rule_dict["cidrs"] if c in _WORLD_CIDRS]
            if not world:
                continue
            sensitive = _exposed_sensitive_ports(rule_dict)
            ports = f"{rule_dict.get('from_port')}-{rule_dict.get('to_port')}"
            if sensitive:
                names = ", ".join(f"{p} ({_SENSITIVE_PORTS[p]})" for p in sensitive)
                yield Finding(
                    "public-ingress",
                    Severity.CRITICAL,
                    change.address,
                    f"ingress {ports}/{rule_dict.get('protocol')} open to "
                    f"{', '.join(world)} exposes {names}",
                    remediation="Restrict the CIDR to a bastion/VPN range or "
                    "use SSM Session Manager / a private endpoint.",
                )
            else:
                yield Finding(
                    "public-ingress",
                    Severity.HIGH,
                    change.address,
                    f"ingress {ports}/{rule_dict.get('protocol')} open to "
                    f"{', '.join(world)}",
                    remediation="Restrict the CIDR, or waive this rule for "
                    "the resource if it is an intentional public endpoint.",
                )


@rule(
    "public-exposure",
    "Publicly accessible data/service endpoint",
    "RDS publicly_accessible, public S3 ACLs, disabled S3 public-access "
    "blocks, and EKS public API endpoints open to 0.0.0.0/0.",
)
def public_exposure(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for change in _upserts(plan):
        after = change.after if isinstance(change.after, dict) else {}
        if change.type in {"aws_db_instance", "aws_rds_cluster_instance"}:
            if after.get("publicly_accessible") is True:
                yield Finding(
                    "public-exposure",
                    Severity.CRITICAL,
                    change.address,
                    "database is publicly_accessible",
                    remediation="Set publicly_accessible = false and reach "
                    "the database from inside the VPC.",
                )
        elif change.type == "aws_s3_bucket":
            acl = str(after.get("acl") or "")
            if acl.startswith("public-"):
                yield Finding(
                    "public-exposure",
                    Severity.CRITICAL,
                    change.address,
                    f"S3 bucket ACL is {acl!r}",
                    remediation="Use a private ACL and grant access through "
                    "a bucket policy / IAM.",
                )
        elif change.type == "aws_s3_bucket_public_access_block":
            disabled = [
                key
                for key in (
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets",
                )
                if after.get(key) is False
            ]
            if disabled:
                yield Finding(
                    "public-exposure",
                    Severity.HIGH,
                    change.address,
                    "S3 public access block disabled: " + ", ".join(disabled),
                    remediation="Enable all four public-access-block settings.",
                )
        elif change.type == "aws_s3_bucket_policy":
            for _attr, document in _policy_documents(change):
                for statement in _statements(document):
                    if str(statement.get("Effect", "Allow")).lower() != "allow":
                        continue
                    if "*" in _principal_values(statement.get("Principal")):
                        yield Finding(
                            "public-exposure",
                            Severity.CRITICAL,
                            change.address,
                            'bucket policy allows Principal "*" (public)',
                            path="policy",
                            remediation="Name the exact principals or use "
                            "aws:PrincipalOrgID / SourceArn conditions.",
                        )
        elif change.type == "aws_eks_cluster":
            for vpc in after.get("vpc_config") or []:
                if not isinstance(vpc, dict):
                    continue
                cidrs = vpc.get("public_access_cidrs") or []
                if vpc.get("endpoint_public_access") is True and (
                    not cidrs or _WORLD_CIDRS & set(cidrs)
                ):
                    yield Finding(
                        "public-exposure",
                        Severity.HIGH,
                        change.address,
                        "EKS API endpoint is public and open to 0.0.0.0/0",
                        remediation="Disable the public endpoint or restrict "
                        "public_access_cidrs to known egress ranges.",
                    )


# ---------------------------------------------------------------------------
# Encryption, backup, deletion protection
# ---------------------------------------------------------------------------

_ENCRYPTION_ATTRS: dict[str, tuple[str, ...]] = {
    "aws_db_instance": ("storage_encrypted",),
    "aws_rds_cluster": ("storage_encrypted",),
    "aws_ebs_volume": ("encrypted",),
    "aws_efs_file_system": ("encrypted",),
    "aws_elasticache_replication_group": ("at_rest_encryption_enabled",),
    "aws_redshift_cluster": ("encrypted",),
    "aws_docdb_cluster": ("storage_encrypted",),
    "aws_neptune_cluster": ("storage_encrypted",),
}


@rule(
    "encryption-disabled",
    "Encryption at rest disabled",
    "Explicit false on the encryption attribute of RDS/EBS/EFS/ElastiCache/"
    "Redshift/DocDB/Neptune. Turning encryption off (true -> false) is "
    "critical; creating unencrypted is high.",
)
def encryption_disabled(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for change in _upserts(plan):
        for attr in _ENCRYPTION_ATTRS.get(change.type, ()):
            if (
                change.is_create
                and attr not in (change.after or {})
                and not change.unknown_attr(attr)
            ):
                # Absent is not explicit false: the provider default
                # decides, so this is a visibility note, not a block.
                yield Finding(
                    "encryption-disabled",
                    Severity.LOW,
                    change.address,
                    f"{attr} is not set in the plan; the provider "
                    "default decides encryption at rest",
                    path=attr,
                    remediation=f"Set {attr} = true explicitly so the "
                    "plan itself proves encryption.",
                )
            if change.after_attr(attr) is False:
                regression = change.before_attr(attr) is True
                yield Finding(
                    "encryption-disabled",
                    Severity.CRITICAL if regression else Severity.HIGH,
                    change.address,
                    f"{attr} is false"
                    + (" (encryption is being turned OFF)" if regression else ""),
                    path=attr,
                    remediation=f"Set {attr} = true (note: enabling it on an "
                    "existing resource may force replacement — plan for it).",
                )


@rule(
    "backup-and-deletion-protection",
    "Backups or deletion protection weakened",
    "RDS backup_retention_period = 0, deletion_protection = false, or "
    "skip_final_snapshot = true on a database.",
)
def backup_and_deletion_protection(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for change in _upserts(plan):
        if change.type not in {"aws_db_instance", "aws_rds_cluster"}:
            continue
        retention = change.after_attr("backup_retention_period")
        if retention == 0:
            yield Finding(
                "backup-and-deletion-protection",
                Severity.HIGH,
                change.address,
                "backup_retention_period is 0 (automated backups disabled)",
                path="backup_retention_period",
                remediation="Set a retention period that matches the RPO.",
            )
        if change.after_attr("deletion_protection") is False:
            regression = change.before_attr("deletion_protection") is True
            yield Finding(
                "backup-and-deletion-protection",
                Severity.HIGH if regression else Severity.MEDIUM,
                change.address,
                "deletion_protection is false"
                + (" (protection is being removed)" if regression else ""),
                path="deletion_protection",
                remediation="Enable deletion_protection outside ephemeral "
                "environments.",
            )
        if change.after_attr("skip_final_snapshot") is True:
            yield Finding(
                "backup-and-deletion-protection",
                Severity.MEDIUM,
                change.address,
                "skip_final_snapshot is true (destroy leaves no final snapshot)",
                path="skip_final_snapshot",
                remediation="Set skip_final_snapshot = false for anything "
                "holding real data.",
            )


# ---------------------------------------------------------------------------
# IAM policy documents
# ---------------------------------------------------------------------------

_POLICY_ATTRS = ("policy", "assume_role_policy", "inline_policy")


def _policy_documents(change: ResourceChange) -> list[tuple[str, dict[str, Any]]]:
    documents: list[tuple[str, dict[str, Any]]] = []
    after = change.after if isinstance(change.after, dict) else {}
    for attr in _POLICY_ATTRS:
        raw = after.get(attr)
        candidates: list[Any] = []
        if isinstance(raw, str):
            candidates = [raw]
        elif isinstance(raw, list):  # inline_policy blocks on aws_iam_role
            candidates = [
                block.get("policy") for block in raw if isinstance(block, dict)
            ]
        for candidate in candidates:
            if not isinstance(candidate, str) or not candidate.strip():
                continue
            try:
                parsed = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                documents.append((attr, parsed))
    return documents


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _statements(document: dict[str, Any]) -> list[dict[str, Any]]:
    statements = document.get("Statement") or []
    if isinstance(statements, dict):
        statements = [statements]
    return [s for s in statements if isinstance(s, dict)]


def _principal_values(principal: Any) -> list[str]:
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, dict):
        values: list[str] = []
        for value in principal.values():
            values.extend(_as_list(value))
        return values
    return []


@rule(
    "iam-wildcard",
    "Wildcard IAM permissions",
    'Allow statements with Action "*" or "service:*" on Resource "*", '
    'and trust policies whose Principal is "*". Deny statements and '
    "scoped resources are not flagged.",
)
def iam_wildcard(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for change in _upserts(plan):
        if change.type in {
            "aws_iam_role_policy_attachment",
            "aws_iam_user_policy_attachment",
            "aws_iam_group_policy_attachment",
            "aws_iam_policy_attachment",
        }:
            arn = str(change.after_attr("policy_arn") or "")
            if arn.endswith(":policy/AdministratorAccess") or arn.endswith(
                ":policy/IAMFullAccess"
            ):
                yield Finding(
                    "iam-wildcard",
                    Severity.CRITICAL,
                    change.address,
                    f"attaches AWS managed policy {arn.rsplit('/', 1)[-1]} "
                    "(full administrative access)",
                    path="policy_arn",
                    remediation="Attach a scoped policy instead of "
                    "AdministratorAccess/IAMFullAccess.",
                )
        for attr, document in _policy_documents(change):
            for statement in _statements(document):
                if str(statement.get("Effect", "Allow")).lower() != "allow":
                    continue
                actions = _as_list(statement.get("Action"))
                resources = _as_list(statement.get("Resource"))
                wildcard_actions = [a for a in actions if a == "*" or a.endswith(":*")]
                if wildcard_actions and "*" in resources:
                    severity = (
                        Severity.CRITICAL if "*" in wildcard_actions else Severity.HIGH
                    )
                    yield Finding(
                        "iam-wildcard",
                        severity,
                        change.address,
                        f'{attr} allows {", ".join(wildcard_actions)} on Resource "*"',
                        path=attr,
                        remediation="Scope actions and resources to what the "
                        "workload actually uses (access-analyzer policy "
                        "generation helps).",
                    )
                if "*" in _principal_values(statement.get("Principal")):
                    yield Finding(
                        "iam-wildcard",
                        Severity.CRITICAL,
                        change.address,
                        f'{attr} trusts Principal "*" (any AWS account)',
                        path=attr,
                        remediation="Name the exact principals and add an "
                        "aws:PrincipalOrgID / ExternalId condition.",
                    )


# ---------------------------------------------------------------------------
# Tags, capacity, secrets
# ---------------------------------------------------------------------------

_TAGGABLE_TYPES = frozenset(
    {
        "aws_instance",
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_s3_bucket",
        "aws_vpc",
        "aws_subnet",
        "aws_security_group",
        "aws_lambda_function",
        "aws_ecs_service",
        "aws_ecs_cluster",
        "aws_eks_cluster",
        "aws_dynamodb_table",
        "aws_sqs_queue",
        "aws_sns_topic",
        "aws_kms_key",
        "aws_ebs_volume",
        "aws_autoscaling_group",
        "aws_lb",
        "aws_elasticache_cluster",
        "aws_efs_file_system",
    }
)


@rule(
    "missing-required-tags",
    "Required tags missing",
    "Taggable resources being created/updated without every required tag "
    "(policy.required_tags, default Environment + Owner). tags and "
    "tags_all (provider default_tags) are merged. Unknown resource types "
    "are skipped rather than guessed at.",
)
def missing_required_tags(plan: Plan, policy: Policy) -> Iterable[Finding]:
    if not policy.required_tags:
        return
    for change in _upserts(plan):
        if change.type not in _TAGGABLE_TYPES:
            continue
        tags: dict[str, Any] = {}
        for key in ("tags_all", "tags"):
            value = change.after_attr(key)
            if isinstance(value, dict):
                tags.update(value)
        missing = [t for t in policy.required_tags if not tags.get(t)]
        if missing:
            yield Finding(
                "missing-required-tags",
                Severity.MEDIUM,
                change.address,
                "missing required tag(s): " + ", ".join(missing),
                path="tags",
                remediation="Add the tags, or set them once via provider default_tags.",
            )


_CAPACITY_ATTRS: dict[str, str] = {
    "aws_autoscaling_group": "desired_capacity",
    "aws_ecs_service": "desired_count",
}


@rule(
    "capacity-collapse",
    "Desired capacity drops to zero or by half",
    "ASG desired_capacity / ECS desired_count going to 0 (high) or "
    "dropping by at least 50% in one apply (medium) — the classic "
    "accidental scale-to-zero.",
)
def capacity_collapse(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for change in _upserts(plan):
        attr = _CAPACITY_ATTRS.get(change.type)
        if attr is None:
            continue
        before, after = change.before_attr(attr), change.after_attr(attr)
        if isinstance(before, bool) or isinstance(after, bool):
            continue
        if not isinstance(before, int) or not isinstance(after, int):
            continue
        if before <= 0 or after >= before:
            continue
        if after == 0:
            severity, wording = Severity.HIGH, "drops to 0"
        elif after * 2 <= before:
            pct = round((before - after) / before * 100)
            severity = Severity.MEDIUM
            wording = f"drops {before} -> {after} (-{pct}%)"
        else:
            continue
        yield Finding(
            "capacity-collapse",
            severity,
            change.address,
            f"{attr} {wording}",
            path=attr,
            remediation="Confirm the scale-down is intentional and not a "
            "variable default leaking into production.",
        )


_SECRET_NAME = re.compile(
    r"(password|passwd|secret|token|private_key|api_key|access_key)", re.I
)


@rule(
    "plaintext-secret",
    "Secret-looking value in plain text",
    "Outputs/variables named like a secret that are not marked sensitive, "
    "literal secret-looking resource attributes, and static provider "
    "credentials in the configuration. Values are never printed.",
)
def plaintext_secret(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for name, output in sorted(plan.output_changes.items()):
        if not isinstance(output, dict):
            continue
        actions = output.get("actions") or []
        if actions in (["no-op"], ["delete"], []):
            continue
        if _SECRET_NAME.search(name) and output.get("after_sensitive") is not True:
            yield Finding(
                "plaintext-secret",
                Severity.HIGH,
                f"output.{name}",
                "output name looks like a secret but is not marked sensitive",
                remediation="Add sensitive = true to the output (and prefer "
                "not outputting secrets at all).",
            )
    for name, variable in sorted(plan.variables.items()):
        if not isinstance(variable, dict):
            continue
        if _SECRET_NAME.search(name) and variable.get("sensitive") is not True:
            yield Finding(
                "plaintext-secret",
                Severity.MEDIUM,
                f"var.{name}",
                "variable name looks like a secret but is not marked sensitive",
                remediation="Declare the variable with sensitive = true.",
            )
    for provider in plan.provider_configs:
        expressions = provider.get("expressions") or {}
        if not isinstance(expressions, dict):
            continue
        for credential in ("access_key", "secret_key"):
            expression = expressions.get(credential)
            if isinstance(expression, dict) and "constant_value" in expression:
                yield Finding(
                    "plaintext-secret",
                    Severity.CRITICAL,
                    f"provider.{provider.get('name', 'unknown')}",
                    f"static {credential} hard-coded in the provider block",
                    remediation="Use environment credentials, an instance/task "
                    "role, or OIDC federation in CI — never static keys in code.",
                )
    for change in _upserts(plan):
        after = change.after if isinstance(change.after, dict) else {}
        for attr, value in sorted(after.items()):
            if (
                _SECRET_NAME.search(attr)
                and isinstance(value, str)
                and value
                and attr not in {"password_wo", "secret_string_wo"}
            ):
                yield Finding(
                    "plaintext-secret",
                    Severity.MEDIUM,
                    change.address,
                    f"attribute {attr!r} carries a literal secret-looking "
                    "value in the plan",
                    path=attr,
                    evidence="(value redacted)",
                    remediation="Source it from a secrets manager / write-only "
                    "attribute and mark the variable sensitive.",
                )


# ---------------------------------------------------------------------------
# Unknown values are not safe values
# ---------------------------------------------------------------------------

_SECURITY_ATTRS: dict[str, tuple[str, ...]] = {
    "aws_db_instance": (
        "publicly_accessible",
        "storage_encrypted",
        "deletion_protection",
        "backup_retention_period",
    ),
    "aws_rds_cluster": (
        "storage_encrypted",
        "deletion_protection",
        "backup_retention_period",
    ),
    "aws_rds_cluster_instance": ("publicly_accessible",),
    "aws_s3_bucket": ("acl",),
    "aws_s3_bucket_public_access_block": (
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ),
    "aws_security_group": ("ingress",),
    "aws_security_group_rule": ("cidr_blocks", "ipv6_cidr_blocks"),
    "aws_vpc_security_group_ingress_rule": ("cidr_ipv4", "cidr_ipv6"),
    "aws_iam_policy": ("policy",),
    "aws_iam_role": ("assume_role_policy", "inline_policy"),
    "aws_s3_bucket_policy": ("policy",),
    "aws_eks_cluster": ("vpc_config",),
    "aws_autoscaling_group": ("desired_capacity",),
    "aws_ecs_service": ("desired_count",),
}


@rule(
    "unknown-security-value",
    "Security-relevant attribute unknown at plan time",
    "after_unknown marks the attribute as computed, so the guard cannot "
    "prove it safe. High by default, so it blocks at the default "
    "fail_on=high gate: unknown is never treated as safe, and never "
    "guessed at either. Downgrade via severity_overrides if your "
    "pipeline reviews unknowns another way.",
)
def unknown_security_value(plan: Plan, policy: Policy) -> Iterable[Finding]:
    for change in _upserts(plan):
        attrs = list(_SECURITY_ATTRS.get(change.type, ()))
        for attr in _ENCRYPTION_ATTRS.get(change.type, ()):
            if attr not in attrs:
                attrs.append(attr)
        for attr in attrs:
            if change.unknown_attr(attr):
                yield Finding(
                    "unknown-security-value",
                    Severity.HIGH,
                    change.address,
                    f"{attr} is unknown at plan time (after_unknown); "
                    "the guard cannot prove it safe",
                    path=attr,
                    remediation="Make the value known at plan time "
                    "(literal/variable) or review the applied result "
                    "right after apply.",
                )


# ---------------------------------------------------------------------------
# Plan-level blast radius
# ---------------------------------------------------------------------------


@rule(
    "blast-radius",
    "Plan touches an unusually large share of the stack",
    "Too many destroys/replacements at once, a large fraction of all "
    "resources changing, or a mass update of one resource type — signals "
    "of a provider upgrade, a moved module or a variable flip that "
    "deserves a staged apply. Thresholds live in policy.blast_radius.",
)
def blast_radius(plan: Plan, policy: Policy) -> Iterable[Finding]:
    changed = plan.changed_resources
    destructive = [c for c in changed if c.is_delete or c.is_replace]
    if len(destructive) > policy.max_destructive:
        yield Finding(
            "blast-radius",
            Severity.HIGH,
            "(plan)",
            f"{len(destructive)} resources will be destroyed or replaced "
            f"(policy limit {policy.max_destructive})",
            remediation="Split the change or apply with -target in stages, "
            "with backups verified first.",
        )
    total = len(plan.managed_changes)
    if total >= policy.min_resources_for_ratio and total:
        ratio = len(changed) / total
        if ratio > policy.max_changed_ratio:
            yield Finding(
                "blast-radius",
                Severity.MEDIUM,
                "(plan)",
                f"{len(changed)}/{total} resources change in one apply "
                f"({ratio:.0%}, policy limit {policy.max_changed_ratio:.0%})",
                remediation="Check for a provider/module version bump or a "
                "shared variable change behind the churn.",
            )
    by_type = Counter(c.type for c in changed if c.is_update)
    for resource_type, count in sorted(by_type.items()):
        if count > policy.max_same_type_updates:
            yield Finding(
                "blast-radius",
                Severity.MEDIUM,
                "(plan)",
                f"{count} {resource_type} resources update in one apply "
                f"(policy limit {policy.max_same_type_updates})",
                remediation="Confirm the mass update is expected (e.g. tag "
                "or AMI rollout) before applying.",
            )


@rule(
    "waiver-expired",
    "Waiver past its expiry date",
    "Generated by the engine, not by scanning the plan: a waiver whose "
    "expiry date has passed stops suppressing its finding, and this "
    "finding makes the stale exception impossible to miss.",
)
def _waiver_expired(plan: Plan, policy: Policy) -> Iterable[Finding]:
    return ()
