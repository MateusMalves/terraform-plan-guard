import json

import pytest

from terraform_plan_guard import Policy, evaluate, parse_plan

TAGS = {"Environment": "prod", "Owner": "platform"}


def change(address, type_, actions, before=None, after=None, **change_kw):
    body = {
        "actions": actions,
        "before": before,
        "after": after,
        "after_unknown": {},
        "before_sensitive": {},
        "after_sensitive": {},
    }
    body.update(change_kw)
    return {
        "address": address,
        "mode": "managed",
        "type": type_,
        "name": address.rsplit(".", 1)[-1],
        "change": body,
    }


def plan_json(changes, **top_level):
    document = {
        "format_version": "1.2",
        "terraform_version": "1.9.8",
        "resource_changes": changes,
        "output_changes": {},
        "variables": {},
        "configuration": {"provider_config": []},
    }
    document.update(top_level)
    return json.dumps(document)


def run(changes, policy=None, **top_level):
    plan = parse_plan(plan_json(changes, **top_level))
    return evaluate(plan, policy or Policy())


def findings_for(report, rule_id):
    return [f for f in report.findings if f.rule_id == rule_id]


@pytest.fixture
def tags():
    return dict(TAGS)
