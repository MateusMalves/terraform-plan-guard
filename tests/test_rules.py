import json

from conftest import TAGS, change, findings_for, run

from terraform_plan_guard import Policy, Severity


def sg(ingress, actions=None, before=None):
    return change(
        "aws_security_group.web",
        "aws_security_group",
        actions or ["create"],
        before=before,
        after={"ingress": ingress, "tags": TAGS},
    )


# --- destructive-change ----------------------------------------------------


def test_delete_protected_is_critical_delete_other_is_high():
    report = run(
        [
            change("aws_db_instance.main", "aws_db_instance", ["delete"], before={}),
            change("aws_instance.tmp", "aws_instance", ["delete"], before={}),
        ]
    )
    found = {f.address: f for f in findings_for(report, "destructive-change")}
    assert found["aws_db_instance.main"].severity is Severity.CRITICAL
    assert found["aws_instance.tmp"].severity is Severity.HIGH
    assert not report.passed


def test_replace_reports_forcing_paths_and_order():
    report = run(
        [
            change(
                "aws_instance.app",
                "aws_instance",
                ["create", "delete"],
                before={},
                after={"tags": TAGS},
                replace_paths=[["ami"], ["user_data"]],
            )
        ]
    )
    [finding] = findings_for(report, "destructive-change")
    assert finding.severity is Severity.MEDIUM
    assert "create-before-destroy" in finding.message
    assert "ami" in finding.message and "user_data" in finding.message


def test_noop_and_create_do_not_trigger_destructive():
    report = run(
        [
            change("aws_db_instance.main", "aws_db_instance", ["no-op"], {}, {}),
            change(
                "aws_s3_bucket.new",
                "aws_s3_bucket",
                ["create"],
                after={"acl": "private", "tags": TAGS},
            ),
        ]
    )
    assert findings_for(report, "destructive-change") == []


def test_extra_protected_types_from_policy():
    policy = Policy(protected_types=frozenset({"aws_lambda_function"}))
    report = run(
        [change("aws_lambda_function.f", "aws_lambda_function", ["delete"], before={})],
        policy=policy,
    )
    [finding] = findings_for(report, "destructive-change")
    assert finding.severity is Severity.CRITICAL


# --- public-ingress ---------------------------------------------------------


def test_ssh_open_to_world_is_critical():
    report = run(
        [
            sg(
                [
                    {
                        "from_port": 22,
                        "to_port": 22,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                    }
                ]
            )
        ]
    )
    [finding] = findings_for(report, "public-ingress")
    assert finding.severity is Severity.CRITICAL
    assert "SSH" in finding.message


def test_all_protocol_open_to_world_is_critical():
    report = run(
        [
            sg(
                [
                    {
                        "from_port": 0,
                        "to_port": 0,
                        "protocol": "-1",
                        "ipv6_cidr_blocks": ["::/0"],
                    }
                ]
            )
        ]
    )
    [finding] = findings_for(report, "public-ingress")
    assert finding.severity is Severity.CRITICAL


def test_public_https_is_high_and_private_ssh_is_clean():
    report = run(
        [
            sg(
                [
                    {
                        "from_port": 443,
                        "to_port": 443,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                    },
                    {
                        "from_port": 22,
                        "to_port": 22,
                        "protocol": "tcp",
                        "cidr_blocks": ["10.0.0.0/8"],
                    },
                ]
            )
        ]
    )
    [finding] = findings_for(report, "public-ingress")
    assert finding.severity is Severity.HIGH
    assert "443" in finding.message


def test_port_range_covering_database_is_critical():
    report = run(
        [
            change(
                "aws_vpc_security_group_ingress_rule.db",
                "aws_vpc_security_group_ingress_rule",
                ["create"],
                after={
                    "from_port": 5000,
                    "to_port": 6000,
                    "ip_protocol": "tcp",
                    "cidr_ipv4": "0.0.0.0/0",
                },
            )
        ]
    )
    [finding] = findings_for(report, "public-ingress")
    assert finding.severity is Severity.CRITICAL
    assert "PostgreSQL" in finding.message


def test_egress_rule_is_not_ingress():
    report = run(
        [
            change(
                "aws_security_group_rule.out",
                "aws_security_group_rule",
                ["create"],
                after={
                    "type": "egress",
                    "from_port": 0,
                    "to_port": 65535,
                    "protocol": "tcp",
                    "cidr_blocks": ["0.0.0.0/0"],
                },
            )
        ]
    )
    assert findings_for(report, "public-ingress") == []


# --- public-exposure / encryption / backup ----------------------------------


def db(after, before=None, actions=None):
    merged = {"tags": TAGS}
    merged.update(after)
    return change(
        "aws_db_instance.main",
        "aws_db_instance",
        actions or ["create"],
        before=before,
        after=merged,
    )


def test_public_database_and_bucket():
    report = run(
        [
            db({"publicly_accessible": True}),
            change(
                "aws_s3_bucket.b",
                "aws_s3_bucket",
                ["create"],
                after={"acl": "public-read-write", "tags": TAGS},
            ),
            change(
                "aws_s3_bucket_public_access_block.b",
                "aws_s3_bucket_public_access_block",
                ["create"],
                after={
                    "block_public_acls": True,
                    "block_public_policy": False,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                },
            ),
        ]
    )
    found = findings_for(report, "public-exposure")
    assert len(found) == 3
    assert {f.severity for f in found} == {Severity.CRITICAL, Severity.HIGH}


def test_eks_public_endpoint():
    def eks(cidrs):
        return change(
            "aws_eks_cluster.main",
            "aws_eks_cluster",
            ["create"],
            after={
                "vpc_config": [
                    {"endpoint_public_access": True, "public_access_cidrs": cidrs}
                ],
                "tags": TAGS,
            },
        )

    assert findings_for(run([eks(["0.0.0.0/0"])]), "public-exposure")
    assert findings_for(run([eks(["203.0.113.0/24"])]), "public-exposure") == []


def test_encryption_regression_is_critical_new_unencrypted_is_high():
    regression = run(
        [
            db(
                {"storage_encrypted": False},
                before={"storage_encrypted": True},
                actions=["update"],
            )
        ]
    )
    [finding] = findings_for(regression, "encryption-disabled")
    assert finding.severity is Severity.CRITICAL

    fresh = run([db({"storage_encrypted": False})])
    [finding] = findings_for(fresh, "encryption-disabled")
    assert finding.severity is Severity.HIGH

    clean = run([db({"storage_encrypted": True})])
    assert findings_for(clean, "encryption-disabled") == []


def test_backup_and_deletion_protection():
    report = run(
        [
            db(
                {
                    "backup_retention_period": 0,
                    "deletion_protection": False,
                    "skip_final_snapshot": True,
                },
                before={"deletion_protection": True},
                actions=["update"],
            )
        ]
    )
    found = findings_for(report, "backup-and-deletion-protection")
    assert len(found) == 3
    severities = {f.path: f.severity for f in found}
    assert severities["backup_retention_period"] is Severity.HIGH
    assert severities["deletion_protection"] is Severity.HIGH  # regression
    assert severities["skip_final_snapshot"] is Severity.MEDIUM


# --- iam-wildcard ------------------------------------------------------------


def iam_policy(statements, attr="policy", type_="aws_iam_policy"):
    document = {"Version": "2012-10-17", "Statement": statements}
    return change(f"{type_}.p", type_, ["create"], after={attr: json.dumps(document)})


def test_iam_full_admin_is_critical_service_wildcard_is_high():
    report = run(
        [
            iam_policy([{"Effect": "Allow", "Action": "*", "Resource": "*"}]),
        ]
    )
    [finding] = findings_for(report, "iam-wildcard")
    assert finding.severity is Severity.CRITICAL

    report = run(
        [iam_policy([{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}])]
    )
    [finding] = findings_for(report, "iam-wildcard")
    assert finding.severity is Severity.HIGH


def test_iam_scoped_and_deny_are_clean():
    report = run(
        [
            iam_policy(
                [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::assets/*",
                    },
                    {"Effect": "Deny", "Action": "*", "Resource": "*"},
                    {
                        "Effect": "Allow",
                        "Action": "s3:*",
                        "Resource": "arn:aws:s3:::assets/*",
                    },
                ]
            )
        ]
    )
    assert findings_for(report, "iam-wildcard") == []


def test_iam_trust_principal_wildcard():
    report = run(
        [
            iam_policy(
                [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "*"},
                        "Action": "sts:AssumeRole",
                    }
                ],
                attr="assume_role_policy",
                type_="aws_iam_role",
            )
        ]
    )
    [finding] = findings_for(report, "iam-wildcard")
    assert finding.severity is Severity.CRITICAL
    assert "Principal" in finding.message


def test_iam_invalid_json_policy_is_ignored_not_crash():
    report = run(
        [
            change(
                "aws_iam_policy.p",
                "aws_iam_policy",
                ["create"],
                after={"policy": "${aws_iam_policy_document.x.json}"},
            )
        ]
    )
    assert findings_for(report, "iam-wildcard") == []


# --- tags / capacity / secrets ----------------------------------------------


def test_missing_tags_merges_tags_all():
    missing = run(
        [
            change(
                "aws_instance.app",
                "aws_instance",
                ["create"],
                after={"tags": {"Environment": "prod"}},
            )
        ]
    )
    [finding] = findings_for(missing, "missing-required-tags")
    assert "Owner" in finding.message

    via_defaults = run(
        [
            change(
                "aws_instance.app",
                "aws_instance",
                ["create"],
                after={"tags": {}, "tags_all": TAGS},
            )
        ]
    )
    assert findings_for(via_defaults, "missing-required-tags") == []

    unknown_type = run(
        [change("aws_route53_record.r", "aws_route53_record", ["create"], after={})]
    )
    assert findings_for(unknown_type, "missing-required-tags") == []


def test_capacity_collapse_thresholds():
    def asg(before, after):
        return change(
            "aws_autoscaling_group.w",
            "aws_autoscaling_group",
            ["update"],
            before={"desired_capacity": before},
            after={"desired_capacity": after, "tags": TAGS},
        )

    [f] = findings_for(run([asg(4, 0)]), "capacity-collapse")
    assert f.severity is Severity.HIGH
    [f] = findings_for(run([asg(4, 2)]), "capacity-collapse")
    assert f.severity is Severity.MEDIUM
    assert findings_for(run([asg(4, 3)]), "capacity-collapse") == []
    assert findings_for(run([asg(2, 6)]), "capacity-collapse") == []


def test_plaintext_secret_output_variable_provider_and_attribute():
    report = run(
        [
            change(
                "aws_db_instance.main",
                "aws_db_instance",
                ["create"],
                after={"password": "super-secret-value", "tags": TAGS},
            )
        ],
        output_changes={
            "db_password": {
                "actions": ["create"],
                "after": "super-secret-value",
                "after_sensitive": False,
            },
            "api_url": {
                "actions": ["create"],
                "after": "https://x",
                "after_sensitive": False,
            },
        },
        variables={
            "api_token": {"value": "tok", "sensitive": False},
            "region": {"value": "us-east-1", "sensitive": False},
        },
        configuration={
            "provider_config": [
                {
                    "name": "aws",
                    "expressions": {"secret_key": {"constant_value": "AKIA-EXAMPLE"}},
                }
            ]
        },
    )
    found = findings_for(report, "plaintext-secret")
    addresses = {f.address for f in found}
    assert addresses == {
        "output.db_password",
        "var.api_token",
        "provider.aws",
        "aws_db_instance.main",
    }
    for finding in found:
        assert "super-secret-value" not in finding.message + finding.evidence
        assert "AKIA-EXAMPLE" not in finding.message + finding.evidence


def test_sensitive_output_is_clean():
    report = run(
        [],
        output_changes={
            "db_password": {
                "actions": ["create"],
                "after": "x",
                "after_sensitive": True,
            }
        },
    )
    assert findings_for(report, "plaintext-secret") == []


# --- blast radius -------------------------------------------------------------


def test_blast_radius_destructive_limit():
    changes = [
        change(f"aws_instance.n{i}", "aws_instance", ["delete"], before={})
        for i in range(6)
    ]
    report = run(changes)
    [finding] = findings_for(report, "blast-radius")
    assert finding.severity is Severity.HIGH
    assert "6 resources" in finding.message


def test_blast_radius_changed_ratio():
    changes = [
        change(
            f"aws_sqs_queue.q{i}",
            "aws_sqs_queue",
            ["update"] if i < 8 else ["no-op"],
            before={},
            after={"tags": TAGS},
        )
        for i in range(10)
    ]
    report = run(changes)
    messages = [f.message for f in findings_for(report, "blast-radius")]
    assert any("8/10" in m for m in messages)


def test_blast_radius_mass_same_type_update():
    policy = Policy(max_same_type_updates=3, min_resources_for_ratio=100)
    changes = [
        change(
            f"aws_sqs_queue.q{i}",
            "aws_sqs_queue",
            ["update"],
            before={},
            after={"tags": TAGS},
        )
        for i in range(4)
    ]
    report = run(changes, policy=policy)
    [finding] = findings_for(report, "blast-radius")
    assert "aws_sqs_queue" in finding.message


def test_small_plan_has_no_blast_radius_finding():
    report = run(
        [
            change(
                "aws_sqs_queue.q",
                "aws_sqs_queue",
                ["update"],
                before={},
                after={"tags": TAGS},
            )
        ]
    )
    assert findings_for(report, "blast-radius") == []
    assert report.passed
