"""Hardening matrix: real Terraform JSON shape, waivers, rule precision."""

import datetime as dt
import json
from pathlib import Path

import pytest
from conftest import TAGS, change, findings_for, plan_json, run

from terraform_plan_guard import Policy, evaluate, parse_plan
from terraform_plan_guard.cli import main
from terraform_plan_guard.models import Severity
from terraform_plan_guard.plan import PlanError
from terraform_plan_guard.policy import Waiver

FIXTURE = (
    Path(__file__).parent / "fixtures" / "terraform-show-json-provider-config.json"
)


# --- item 1: official provider_config map -----------------------------------


def test_official_provider_config_map_fires_static_credentials():
    plan = parse_plan(FIXTURE.read_text())
    assert [p["name"] for p in plan.provider_configs] == ["aws", "aws"]
    report = evaluate(plan, Policy())
    found = findings_for(report, "plaintext-secret")
    assert {f.address for f in found} == {"provider.aws"}
    assert len(found) == 2  # access_key + secret_key
    assert all(f.severity is Severity.CRITICAL for f in found)
    blob = " ".join(f.message + f.evidence for f in found)
    assert "AKIA-EXAMPLE-STATIC" not in blob
    assert "example-secret-value" not in blob


@pytest.mark.parametrize(
    "configuration",
    [
        None,
        {},
        {"provider_config": None},
        {"provider_config": {}},
        {"provider_config": []},
    ],
)
def test_provider_config_absent_or_empty_is_fine(configuration):
    document = json.loads(plan_json([]))
    if configuration is None:
        document.pop("configuration", None)
    else:
        document["configuration"] = configuration
    plan = parse_plan(json.dumps(document))
    assert plan.provider_configs == []


@pytest.mark.parametrize(
    "configuration",
    [
        "aws",
        {"provider_config": "aws"},
        {"provider_config": 42},
        {"provider_config": {"aws": "not-an-object"}},
        {"provider_config": {"aws": {"expressions": "nope"}}},
        {"provider_config": ["not-an-object"]},
    ],
)
def test_provider_config_malformed_is_plan_error_not_false_success(configuration):
    document = json.loads(plan_json([]))
    document["configuration"] = configuration
    with pytest.raises(PlanError, match="provider_config|configuration"):
        parse_plan(json.dumps(document))


def test_legacy_list_provider_config_still_accepted():
    document = json.loads(plan_json([]))
    document["configuration"] = {
        "provider_config": [
            {"name": "aws", "expressions": {"access_key": {"constant_value": "x"}}}
        ]
    }
    report = evaluate(parse_plan(json.dumps(document)), Policy())
    assert findings_for(report, "plaintext-secret")


# --- item 4: waiver semantics ------------------------------------------------


def _sg_report(waivers, today):
    changes = [
        change(
            "aws_security_group.web",
            "aws_security_group",
            ["create"],
            after={
                "ingress": [
                    {
                        "from_port": 443,
                        "to_port": 443,
                        "protocol": "tcp",
                        "cidr_blocks": ["0.0.0.0/0"],
                        "ipv6_cidr_blocks": [],
                    }
                ],
                "tags": TAGS,
            },
        )
    ]
    plan = parse_plan(plan_json(changes))
    return evaluate(plan, Policy(waivers=waivers), today=today)


def test_waiver_valid_through_expiry_date_inclusive():
    waiver = Waiver(
        "public-ingress", "aws_security_group.web", "alb", dt.date(2027, 6, 30)
    )
    on_day = _sg_report((waiver,), dt.date(2027, 6, 30))
    assert findings_for(on_day, "public-ingress") == []
    assert len(on_day.waived) == 1
    day_after = _sg_report((waiver,), dt.date(2027, 7, 1))
    assert findings_for(day_after, "public-ingress")
    assert findings_for(day_after, "waiver-expired")


def test_waiver_wrong_address_or_rule_does_not_suppress():
    today = dt.date(2027, 1, 1)
    wrong_addr = Waiver(
        "public-ingress", "aws_security_group.other", "x", dt.date(2027, 6, 30)
    )
    assert findings_for(_sg_report((wrong_addr,), today), "public-ingress")
    wrong_rule = Waiver(
        "public-exposure", "aws_security_group.web", "x", dt.date(2027, 6, 30)
    )
    assert findings_for(_sg_report((wrong_rule,), today), "public-ingress")
    glob = Waiver("public-ingress", "aws_security_group.*", "x", dt.date(2027, 6, 30))
    assert findings_for(_sg_report((glob,), today), "public-ingress") == []


def test_unknown_security_value_is_not_treated_as_safe():
    report = run(
        [
            change(
                "aws_db_instance.main",
                "aws_db_instance",
                ["create"],
                after={"tags": TAGS},
                after_unknown={"publicly_accessible": True, "storage_encrypted": True},
            )
        ]
    )
    found = findings_for(report, "unknown-security-value")
    assert {f.path for f in found} == {"publicly_accessible", "storage_encrypted"}
    assert all(f.severity is Severity.HIGH for f in found)
    assert report.blocking == found  # blocks at default fail_on=high
    # unknown encryption must not also claim "absent/default" or "disabled"
    assert findings_for(report, "encryption-disabled") == []


def _unknown_change():
    return [
        change(
            "aws_db_instance.main",
            "aws_db_instance",
            ["create"],
            after={"tags": TAGS},
            after_unknown={"publicly_accessible": True},
        )
    ]


def test_unknown_security_value_blocks_cli_by_default(tmp_path):
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(plan_json(_unknown_change()))
    assert main(["check", str(plan_file)]) == 1


def test_unknown_security_value_configurable_via_policy():
    downgraded = run(
        _unknown_change(),
        Policy(severity_overrides={"unknown-security-value": Severity.MEDIUM}),
    )
    found = findings_for(downgraded, "unknown-security-value")
    assert [f.severity for f in found] == [Severity.MEDIUM]
    assert downgraded.blocking == []  # reported, does not block
    raised_gate = run(_unknown_change(), Policy(fail_on=Severity.CRITICAL))
    assert findings_for(raised_gate, "unknown-security-value")
    assert raised_gate.blocking == []


def test_invalid_plan_and_policy_exit_2(tmp_path, capsys):
    bad_plan = tmp_path / "plan.json"
    bad_plan.write_text(
        '{"format_version": "1.2", "configuration": {"provider_config": "aws"}}'
    )
    assert main(["check", str(bad_plan)]) == 2
    assert "provider_config" in capsys.readouterr().err
    good_plan = tmp_path / "good.json"
    good_plan.write_text(plan_json([]))
    bad_policy = tmp_path / "policy.toml"
    bad_policy.write_text("fail_on = [")
    assert main(["check", str(good_plan), "--policy", str(bad_policy)]) == 2
    assert "policy.toml" in capsys.readouterr().err
    missing = tmp_path / "nope.json"
    assert main(["check", str(missing)]) == 2
    assert "nope.json" in capsys.readouterr().err


def test_sensitive_values_absent_from_all_formats(tmp_path, capsys):
    secret = "super-secret-value-123"
    changes = [
        change(
            "aws_db_instance.main",
            "aws_db_instance",
            ["create"],
            after={"password": secret, "storage_encrypted": False, "tags": TAGS},
        )
    ]
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(plan_json(changes))
    for fmt in ("text", "json", "markdown", "sarif"):
        assert main(["check", str(plan_file), "--format", fmt]) == 1
        assert secret not in capsys.readouterr().out


# --- item 5: rule precision matrix -------------------------------------------


def _sg(ingress):
    return change(
        "aws_security_group.web",
        "aws_security_group",
        ["create"],
        after={"ingress": ingress, "tags": TAGS},
    )


@pytest.mark.parametrize(
    "ingress,severity",
    [
        (
            [
                {
                    "from_port": 22,
                    "to_port": 22,
                    "protocol": "tcp",
                    "cidr_blocks": ["0.0.0.0/0"],
                }
            ],
            Severity.CRITICAL,
        ),
        (
            [
                {
                    "from_port": 22,
                    "to_port": 22,
                    "protocol": "tcp",
                    "ipv6_cidr_blocks": ["::/0"],
                }
            ],
            Severity.CRITICAL,
        ),
        (
            [
                {
                    "from_port": 8000,
                    "to_port": 9000,
                    "protocol": "tcp",
                    "cidr_blocks": ["0.0.0.0/0"],
                }
            ],
            Severity.HIGH,
        ),
        (
            [
                {
                    "from_port": 0,
                    "to_port": 65535,
                    "protocol": "tcp",
                    "cidr_blocks": ["0.0.0.0/0"],
                }
            ],
            Severity.CRITICAL,
        ),
        (
            [
                {
                    "from_port": 5430,
                    "to_port": 5435,
                    "protocol": "tcp",
                    "cidr_blocks": ["0.0.0.0/0"],
                }
            ],
            Severity.CRITICAL,
        ),
        (
            [
                {
                    "from_port": 443,
                    "to_port": 443,
                    "protocol": "tcp",
                    "cidr_blocks": ["10.0.0.0/8"],
                }
            ],
            None,
        ),
    ],
)
def test_public_ingress_matrix(ingress, severity):
    found = findings_for(run([_sg(ingress)]), "public-ingress")
    if severity is None:
        assert found == []
    else:
        assert [f.severity for f in found] == [severity]


def test_iam_matrix_deny_trust_inline_and_admin_attachment():
    deny = run(
        [
            change(
                "aws_iam_policy.p",
                "aws_iam_policy",
                ["create"],
                after={
                    "policy": json.dumps(
                        {
                            "Statement": [
                                {"Effect": "Deny", "Action": "*", "Resource": "*"}
                            ]
                        }
                    )
                },
            )
        ]
    )
    assert findings_for(deny, "iam-wildcard") == []
    inline = run(
        [
            change(
                "aws_iam_role.r",
                "aws_iam_role",
                ["create"],
                after={
                    "inline_policy": [
                        {
                            "name": "x",
                            "policy": json.dumps(
                                {
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Action": ["s3:*"],
                                            "Resource": ["*"],
                                        }
                                    ]
                                }
                            ),
                        }
                    ],
                    "tags": TAGS,
                },
            )
        ]
    )
    assert findings_for(inline, "iam-wildcard")
    admin = run(
        [
            change(
                "aws_iam_role_policy_attachment.a",
                "aws_iam_role_policy_attachment",
                ["create"],
                after={"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
            )
        ]
    )
    [f] = findings_for(admin, "iam-wildcard")
    assert f.severity is Severity.CRITICAL
    scoped = run(
        [
            change(
                "aws_iam_role_policy_attachment.a",
                "aws_iam_role_policy_attachment",
                ["create"],
                after={"policy_arn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"},
            )
        ]
    )
    assert findings_for(scoped, "iam-wildcard") == []


def test_bucket_policy_public_principal():
    report = run(
        [
            change(
                "aws_s3_bucket_policy.b",
                "aws_s3_bucket_policy",
                ["create"],
                after={
                    "policy": json.dumps(
                        {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::b/*",
                                }
                            ]
                        }
                    )
                },
            )
        ]
    )
    [f] = findings_for(report, "public-exposure")
    assert f.severity is Severity.CRITICAL


def test_encryption_absent_vs_false_vs_true():
    absent = run(
        [change("aws_ebs_volume.v", "aws_ebs_volume", ["create"], after={"tags": TAGS})]
    )
    [f] = findings_for(absent, "encryption-disabled")
    assert f.severity is Severity.LOW
    explicit = run(
        [
            change(
                "aws_ebs_volume.v",
                "aws_ebs_volume",
                ["create"],
                after={"encrypted": False, "tags": TAGS},
            )
        ]
    )
    [f] = findings_for(explicit, "encryption-disabled")
    assert f.severity is Severity.HIGH
    on = run(
        [
            change(
                "aws_ebs_volume.v",
                "aws_ebs_volume",
                ["create"],
                after={"encrypted": True, "tags": TAGS},
            )
        ]
    )
    assert findings_for(on, "encryption-disabled") == []


@pytest.mark.parametrize(
    "before,after,expected",
    [
        (10, 0, Severity.HIGH),
        (10, 5, Severity.MEDIUM),
        (10, 4, Severity.MEDIUM),
        (3, 1, Severity.MEDIUM),
        (10, 6, None),
        (10, 10, None),
        (0, 0, None),
    ],
)
def test_capacity_matrix(before, after, expected):
    report = run(
        [
            change(
                "aws_autoscaling_group.a",
                "aws_autoscaling_group",
                ["update"],
                before={"desired_capacity": before},
                after={"desired_capacity": after, "tags": TAGS},
            )
        ]
    )
    found = findings_for(report, "capacity-collapse")
    if expected is None:
        assert found == []
    else:
        assert [f.severity for f in found] == [expected]


def test_blast_radius_configurable_limits_and_mixed_types():
    changes = [
        change(
            f"aws_sqs_queue.q{i}",
            "aws_sqs_queue",
            ["delete"],
            before={"tags": TAGS},
            after=None,
        )
        for i in range(3)
    ]
    strict = Policy(max_destructive=2)
    assert findings_for(run(changes, policy=strict), "blast-radius")
    relaxed = Policy(max_destructive=5, min_resources_for_ratio=100)
    assert findings_for(run(changes, policy=relaxed), "blast-radius") == []
