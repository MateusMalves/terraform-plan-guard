import pytest
from conftest import change, plan_json

from terraform_plan_guard import PlanError, parse_plan
from terraform_plan_guard.diff import REDACTED, deep_diff, is_sensitive, redact


def test_parse_minimal_plan():
    plan = parse_plan(plan_json([change("aws_vpc.main", "aws_vpc", ["create"])]))
    assert plan.terraform_version == "1.9.8"
    assert plan.changes[0].is_create
    assert plan.changed_resources[0].address == "aws_vpc.main"


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        "[]",
        "{}",
        '{"format_version": "2.0"}',
        '{"format_version": "1.2", "resource_changes": {}}',
        '{"format_version": "1.2", "resource_changes": [{"change": {}}]}',
        '{"format_version": "1.2", "resource_changes": '
        '[{"address": "x.y", "change": {"actions": ["explode"]}}]}',
    ],
)
def test_parse_rejects_invalid_documents(raw):
    with pytest.raises(PlanError):
        parse_plan(raw)


def test_replace_action_detection():
    plan = parse_plan(
        plan_json(
            [
                change("a.b", "aws_instance", ["delete", "create"]),
                change("a.c", "aws_instance", ["create", "delete"]),
                change("a.d", "aws_instance", ["no-op"]),
                change("a.e", "aws_instance", ["delete"]),
            ]
        )
    )
    by_address = {c.address: c for c in plan.changes}
    assert by_address["a.b"].is_replace
    assert not by_address["a.b"].create_before_destroy
    assert by_address["a.c"].create_before_destroy
    assert by_address["a.d"].is_noop
    assert by_address["a.e"].is_delete
    assert len(plan.changed_resources) == 3


def test_data_sources_are_not_changes():
    item = change("data.aws_ami.ubuntu", "aws_ami", ["read"])
    item["mode"] = "data"
    plan = parse_plan(plan_json([item]))
    assert plan.changed_resources == []
    assert plan.managed_changes == []


def test_deep_diff_kinds_and_paths():
    diffs = deep_diff(
        {"a": 1, "gone": True, "nested": {"x": [1, 2]}},
        {"a": 2, "new": "hi", "nested": {"x": [1, 3, 4]}},
    )
    by_path = {d.path: d for d in diffs}
    assert by_path["a"].kind == "changed"
    assert by_path["gone"].kind == "removed"
    assert by_path["new"].kind == "added"
    assert by_path["nested.x[1]"].after == 3
    assert by_path["nested.x[2]"].kind == "added"


def test_deep_diff_no_change_is_empty():
    assert deep_diff({"a": [1, {"b": 2}]}, {"a": [1, {"b": 2}]}) == []


def test_sensitive_values_are_redacted_in_diff():
    diffs = deep_diff(
        {"password": "old-secret", "user": "app"},
        {"password": "new-secret", "user": "app"},
        before_sensitive={"password": True},
        after_sensitive={"password": True},
    )
    assert len(diffs) == 1
    assert diffs[0].before == REDACTED
    assert diffs[0].after == REDACTED


def test_redact_whole_subtree_and_lists():
    value = {"creds": {"user": "a", "pass": "b"}, "ports": [22, 443]}
    redacted = redact(value, {"creds": True, "ports": [True, False]})
    assert redacted["creds"] == REDACTED
    assert redacted["ports"] == [REDACTED, 443]
    assert is_sensitive({"a": {"b": True}}, ("a", "b"))
    assert not is_sensitive({"a": {"b": True}}, ("a", "c"))
