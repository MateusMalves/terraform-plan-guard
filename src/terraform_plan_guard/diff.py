"""Deep diff of before/after attribute trees, with sensitive redaction.

Terraform marks sensitive values in parallel ``before_sensitive`` /
``after_sensitive`` trees (``true`` at a node means the whole subtree is
sensitive).  Every value that reaches a report passes through
:func:`redact`, so a finding can never leak a secret that happened to be
in the plan.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

REDACTED = "(sensitive value redacted)"
_MISSING = object()


@dataclass(frozen=True)
class AttributeDiff:
    path: str
    kind: str  # "added" | "removed" | "changed"
    before: Any
    after: Any


def is_sensitive(sensitive_tree: Any, path_parts: tuple[Any, ...]) -> bool:
    node = sensitive_tree
    for part in path_parts:
        if node is True:
            return True
        if isinstance(node, dict) and isinstance(part, str):
            node = node.get(part, False)
        elif isinstance(node, list) and isinstance(part, int):
            node = node[part] if part < len(node) else False
        else:
            return False
    return node is True


def format_path(parts: tuple[Any, ...]) -> str:
    out = ""
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += f".{part}" if out else str(part)
    return out


def redact(value: Any, sensitive_tree: Any, parts: tuple[Any, ...] = ()) -> Any:
    """Return ``value`` with every sensitive subtree replaced by a marker."""
    if is_sensitive(sensitive_tree, parts):
        return REDACTED
    if isinstance(value, dict):
        return {k: redact(v, sensitive_tree, (*parts, k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, sensitive_tree, (*parts, i)) for i, v in enumerate(value)]
    return value


def deep_diff(
    before: Any,
    after: Any,
    before_sensitive: Any = None,
    after_sensitive: Any = None,
) -> list[AttributeDiff]:
    """Attribute-level diff; values are already redacted."""
    diffs: list[AttributeDiff] = []
    _walk(before, after, (), before_sensitive, after_sensitive, diffs)
    return diffs


def _walk(before, after, parts, b_sens, a_sens, out) -> None:
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(set(before) | set(after)):
            _walk(
                before.get(key, _MISSING),
                after.get(key, _MISSING),
                (*parts, key),
                b_sens,
                a_sens,
                out,
            )
        return
    if isinstance(before, list) and isinstance(after, list):
        for index in range(max(len(before), len(after))):
            _walk(
                before[index] if index < len(before) else _MISSING,
                after[index] if index < len(after) else _MISSING,
                (*parts, index),
                b_sens,
                a_sens,
                out,
            )
        return
    if before is _MISSING and after is _MISSING:
        return
    if before is not _MISSING and after is not _MISSING and before == after:
        return
    kind = (
        "added" if before is _MISSING else "removed" if after is _MISSING else "changed"
    )
    out.append(
        AttributeDiff(
            path=format_path(parts),
            kind=kind,
            before=None if before is _MISSING else redact(before, b_sens, parts),
            after=None if after is _MISSING else redact(after, a_sens, parts),
        )
    )
