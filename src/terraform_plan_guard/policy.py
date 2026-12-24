"""Policy configuration (TOML) and time-boxed waivers.

A waiver is an explicit, expiring exception: rule + address glob + reason
+ expiry date.  Expired waivers stop suppressing findings and raise a
finding of their own, so exceptions cannot silently become permanent.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, Severity


class PolicyError(ValueError):
    """The policy file is invalid; the run must not proceed."""


DEFAULT_PROTECTED_TYPES = frozenset(
    {
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_rds_cluster_instance",
        "aws_s3_bucket",
        "aws_dynamodb_table",
        "aws_elasticache_cluster",
        "aws_elasticache_replication_group",
        "aws_efs_file_system",
        "aws_kms_key",
        "aws_vpc",
        "aws_eks_cluster",
        "aws_redshift_cluster",
        "aws_msk_cluster",
        "aws_opensearch_domain",
        "aws_elasticsearch_domain",
    }
)


@dataclass(frozen=True)
class Waiver:
    rule_id: str
    address_glob: str
    reason: str
    expires: _dt.date
    approved_by: str = ""

    def matches(self, finding: Finding) -> bool:
        return finding.rule_id == self.rule_id and fnmatch.fnmatchcase(
            finding.address, self.address_glob
        )

    def is_expired(self, today: _dt.date) -> bool:
        """Expiry is inclusive: the waiver is valid through the whole
        expiry date (local date of the machine running the guard) and
        stops suppressing from the next day.  ``today`` is injectable
        via ``--today`` for audits/tests across timezones."""
        return today > self.expires


@dataclass
class Policy:
    fail_on: Severity = Severity.HIGH
    required_tags: tuple[str, ...] = ("Environment", "Owner")
    protected_types: frozenset[str] = DEFAULT_PROTECTED_TYPES
    disabled_rules: frozenset[str] = frozenset()
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    waivers: tuple[Waiver, ...] = ()
    max_destructive: int = 5
    max_changed_ratio: float = 0.5
    min_resources_for_ratio: int = 10
    max_same_type_updates: int = 20


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        return Policy()
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise PolicyError(f"cannot read policy file {path}: {exc}") from exc
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise PolicyError(f"{path}: invalid TOML: {exc}") from exc
    return policy_from_dict(document, source=str(path))


def policy_from_dict(document: dict, source: str = "<policy>") -> Policy:
    policy = Policy()
    known = {
        "fail_on",
        "required_tags",
        "protected_types",
        "disabled_rules",
        "severity_overrides",
        "waivers",
        "blast_radius",
    }
    unknown = set(document) - known
    if unknown:
        raise PolicyError(f"{source}: unknown keys {sorted(unknown)}")

    if "fail_on" in document:
        try:
            policy.fail_on = Severity.parse(str(document["fail_on"]))
        except ValueError as exc:
            raise PolicyError(f"{source}: fail_on: {exc}") from exc

    if "required_tags" in document:
        policy.required_tags = tuple(_string_list(document, "required_tags", source))
    if "protected_types" in document:
        extra = _string_list(document, "protected_types", source)
        policy.protected_types = DEFAULT_PROTECTED_TYPES | frozenset(extra)
    if "disabled_rules" in document:
        policy.disabled_rules = frozenset(
            _string_list(document, "disabled_rules", source)
        )

    overrides = document.get("severity_overrides") or {}
    if not isinstance(overrides, dict):
        raise PolicyError(f"{source}: severity_overrides must be a table")
    for rule_id, severity in overrides.items():
        try:
            policy.severity_overrides[str(rule_id)] = Severity.parse(str(severity))
        except ValueError as exc:
            raise PolicyError(f"{source}: severity_overrides.{rule_id}: {exc}") from exc

    blast = document.get("blast_radius") or {}
    if not isinstance(blast, dict):
        raise PolicyError(f"{source}: blast_radius must be a table")
    for key in ("max_destructive", "min_resources_for_ratio", "max_same_type_updates"):
        if key in blast:
            value = blast[key]
            if not isinstance(value, int) or value < 0:
                raise PolicyError(f"{source}: blast_radius.{key} must be an int >= 0")
            setattr(policy, key, value)
    if "max_changed_ratio" in blast:
        ratio = blast["max_changed_ratio"]
        if not isinstance(ratio, (int, float)) or not 0 < ratio <= 1:
            raise PolicyError(
                f"{source}: blast_radius.max_changed_ratio must be in (0, 1]"
            )
        policy.max_changed_ratio = float(ratio)

    policy.waivers = tuple(_parse_waivers(document.get("waivers"), source))
    return policy


def _string_list(document: dict, key: str, source: str) -> list[str]:
    value = document[key]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{source}: {key} must be a list of strings")
    return value


def _parse_waivers(raw: object, source: str) -> list[Waiver]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PolicyError(f"{source}: waivers must be a list of tables")
    waivers: list[Waiver] = []
    for index, item in enumerate(raw):
        where = f"{source}: waivers[{index}]"
        if not isinstance(item, dict):
            raise PolicyError(f"{where} must be a table")
        for required in ("rule", "address", "reason", "expires"):
            if not item.get(required):
                raise PolicyError(f"{where} is missing required field {required!r}")
        expires_raw = item["expires"]
        if isinstance(expires_raw, _dt.datetime):
            expires = expires_raw.date()
        elif isinstance(expires_raw, _dt.date):
            expires = expires_raw
        else:
            try:
                expires = _dt.date.fromisoformat(str(expires_raw))
            except ValueError:
                raise PolicyError(
                    f"{where}.expires must be an ISO date (YYYY-MM-DD)"
                ) from None
        waivers.append(
            Waiver(
                rule_id=str(item["rule"]),
                address_glob=str(item["address"]),
                reason=str(item["reason"]),
                expires=expires,
                approved_by=str(item.get("approved_by", "")),
            )
        )
    return waivers
