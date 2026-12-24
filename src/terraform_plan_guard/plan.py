"""Parsing and validation of `terraform show -json <planfile>` output.

Only the stable, documented parts of the plan JSON format are consumed:
``format_version``, ``terraform_version``, ``variables``,
``resource_changes``, ``output_changes`` and
``configuration.provider_config``.  Unknown fields are ignored so newer
Terraform versions keep working; structurally invalid input raises
:class:`PlanError` instead of producing a misleading "pass".
"""

from __future__ import annotations

import json
from typing import Any

from .models import Plan, ResourceChange


class PlanError(ValueError):
    """The input is not a usable Terraform plan JSON document."""


_KNOWN_ACTIONS = {"no-op", "create", "read", "update", "delete"}


def parse_plan(raw: str, source_name: str = "plan.json") -> Plan:
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PlanError(f"{source_name}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise PlanError(f"{source_name}: top level must be a JSON object")

    format_version = str(document.get("format_version", ""))
    if not format_version:
        raise PlanError(
            f"{source_name}: missing format_version — is this the output of "
            "`terraform show -json <planfile>`?"
        )
    major = format_version.split(".")[0]
    if major != "1":
        raise PlanError(
            f"{source_name}: unsupported plan format_version {format_version!r} "
            "(this tool understands format 1.x)"
        )

    raw_changes = document.get("resource_changes")
    if raw_changes is None:
        raw_changes = []
    if not isinstance(raw_changes, list):
        raise PlanError(f"{source_name}: resource_changes must be a list")
    changes = [_parse_change(item, source_name) for item in raw_changes]

    output_changes = document.get("output_changes")
    if output_changes is None:
        output_changes = {}
    if not isinstance(output_changes, dict):
        raise PlanError(f"{source_name}: output_changes must be an object")

    variables = document.get("variables")
    if variables is None:
        variables = {}
    if not isinstance(variables, dict):
        raise PlanError(f"{source_name}: variables must be an object")

    provider_configs = _parse_provider_configs(
        document.get("configuration"), source_name
    )

    return Plan(
        terraform_version=str(document.get("terraform_version", "unknown")),
        format_version=format_version,
        changes=changes,
        output_changes=output_changes,
        variables=variables,
        provider_configs=provider_configs,
        source_name=source_name,
    )


def _parse_change(item: Any, source_name: str) -> ResourceChange:
    if not isinstance(item, dict):
        raise PlanError(f"{source_name}: each resource change must be an object")
    address = item.get("address")
    if not isinstance(address, str) or not address:
        raise PlanError(f"{source_name}: resource change without an address")
    change = item.get("change")
    if not isinstance(change, dict):
        raise PlanError(f"{source_name}: {address} has no change object")
    actions = change.get("actions") or []
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
        raise PlanError(f"{source_name}: {address} has invalid actions")
    unknown = set(actions) - _KNOWN_ACTIONS
    if unknown:
        raise PlanError(
            f"{source_name}: {address} has unknown actions {sorted(unknown)}"
        )
    replace_paths = change.get("replace_paths") or []
    return ResourceChange(
        address=address,
        type=str(item.get("type", "")),
        name=str(item.get("name", "")),
        mode=str(item.get("mode", "managed")),
        actions=tuple(actions),
        before=change.get("before"),
        after=change.get("after"),
        after_unknown=change.get("after_unknown"),
        before_sensitive=change.get("before_sensitive"),
        after_sensitive=change.get("after_sensitive"),
        replace_paths=replace_paths if isinstance(replace_paths, list) else [],
    )


def _parse_provider_configs(
    configuration: Any, source_name: str
) -> list[dict[str, Any]]:
    """Normalise ``configuration.provider_config`` to a list of dicts.

    The official ``terraform show -json`` format is an *object/map* keyed
    by provider name (``"aws"``, ``"aws.west"`` for aliases), each value
    carrying ``name``/``full_name``/``expressions``.  A list shape is
    accepted for backward compatibility with hand-written fixtures.
    Absent/empty is fine; anything malformed raises PlanError instead of
    silently disabling the static-credential rule (no false success).
    """
    if configuration is None:
        return []
    if not isinstance(configuration, dict):
        raise PlanError(
            f"{source_name}: configuration must be an object, "
            f"got {type(configuration).__name__}"
        )
    raw = configuration.get("provider_config")
    if raw is None:
        return []
    entries: list[tuple[str, Any]]
    if isinstance(raw, dict):
        entries = list(raw.items())
    elif isinstance(raw, list):
        entries = [(str(i), item) for i, item in enumerate(raw)]
    else:
        raise PlanError(
            f"{source_name}: configuration.provider_config must be an "
            f"object keyed by provider name, got {type(raw).__name__}"
        )
    configs: list[dict[str, Any]] = []
    for key, item in entries:
        if not isinstance(item, dict):
            raise PlanError(
                f"{source_name}: configuration.provider_config[{key!r}] "
                "must be an object"
            )
        config = dict(item)
        # Official entries carry "name"; fall back to the map key so the
        # finding address stays meaningful for aliases ("aws.west").
        config.setdefault("name", key)
        expressions = config.get("expressions")
        if expressions is not None and not isinstance(expressions, dict):
            raise PlanError(
                f"{source_name}: configuration.provider_config[{key!r}]"
                ".expressions must be an object"
            )
        configs.append(config)
    return configs
