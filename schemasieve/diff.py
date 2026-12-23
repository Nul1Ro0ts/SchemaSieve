"""Expected-vs-actual permission matrix diff and flag classification.

One flag is emitted per (field, role) row at the highest-priority applicable
class: ERROR_DATA_LEAK > {IDOR_CANDIDATE, AUTHZ_LEAK, EXISTENCE_ORACLE} for a
role below the expected minimum > {NESTED_LEAK, FLAG_OFF_LEAK} for a role at or
above the expected minimum. Confidence is ``confirmed`` only when the response
body contains the fixture-unique marker; otherwise ``candidate``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from .fixtures import ROLE_RANK, ROLES, redact
from .models import ExpectedRule, Flag, QuerySpec, Result

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CLASS_ORDER = {
    "IDOR_CANDIDATE": 0,
    "AUTHZ_LEAK": 1,
    "NESTED_LEAK": 2,
    "ERROR_DATA_LEAK": 3,
    "FLAG_OFF_LEAK": 4,
    "EXISTENCE_ORACLE": 5,
}

_SENSITIVE_NAME_RE = re.compile(
    r"(?i)(token|variable|secret|password|credential|email|member|snippet|"
    r"repository|source|code|audit|private|personal|access[_-]?key|job)"
)
_PERMISSION_RE = re.compile(
    r"(?i)(permission|not authorized|unauthorized|forbidden|not allowed|"
    r"insufficient|access denied|you don'?t have access|you do not have access|"
    r"cannot access|can'?t access)"
)
_GENERIC_MISS_RE = re.compile(
    r"(?i)(doesn'?t exist|does not exist|not found|no such)"
)


class DiffError(Exception):
    """Raised when expected_matrix.yaml is missing or malformed."""


@dataclass(slots=True)
class ExpectedMatrix:
    """Flattened expected role matrix plus group metadata."""

    group_min_roles: dict[str, str] = field(default_factory=dict)
    group_rules: dict[str, ExpectedRule] = field(default_factory=dict)
    override_rules: dict[str, ExpectedRule] = field(default_factory=dict)
    enabled_feature_flags: set[str] = field(default_factory=set)

    def resolve(self, field_name: str) -> ExpectedRule | None:
        """Resolve a root field name to its effective rule.

        Overrides beat group defaults. Looks up both ``field`` and
        ``Query.field`` keys. Output: ExpectedRule or None when unmapped.
        Failure modes: none.
        """
        for key in (field_name, f"Query.{field_name}"):
            if key in self.override_rules:
                return self.override_rules[key]
        return self.group_rules.get(field_name) or self.group_rules.get(
            f"Query.{field_name}"
        )


def _rule_from_entry(
    field_name: str,
    entry: dict[str, Any],
    group: str,
    is_override: bool,
    default_sensitive: bool = False,
) -> ExpectedRule:
    min_role = str(entry.get("min_role", "")).strip()
    if min_role not in ROLE_RANK:
        raise DiffError(
            f"expected_matrix entry for {field_name!r} has invalid min_role {min_role!r}"
        )
    feature_flag = entry.get("feature_flag")
    return ExpectedRule(
        field_name=field_name,
        min_role=min_role,
        group=group,
        feature_flag=str(feature_flag) if feature_flag else None,
        sensitive=bool(entry.get("sensitive", default_sensitive)),
        is_override=is_override,
    )


def load_expected_matrix(path: str | Path) -> ExpectedMatrix:
    """Load expected_matrix.yaml.

    Structure: ``groups: {name: {min_role, fields, sensitive?, feature_flag?}}``
    and ``overrides: {Field: {min_role, sensitive?, feature_flag?}}``.
    Inputs: path to YAML.
    Output: flattenable ExpectedMatrix.
    Failure modes: DiffError on missing/invalid YAML, invalid role, or missing
    groups/overrides sections.
    """
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise DiffError(f"cannot read expected matrix {p}: {exc}") from exc
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise DiffError(f"invalid YAML in expected matrix {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise DiffError(f"expected matrix {p} must be a mapping")
    groups_raw = raw.get("groups", {})
    overrides_raw = raw.get("overrides", {})
    if not isinstance(groups_raw, dict) or not isinstance(overrides_raw, dict):
        raise DiffError("expected matrix 'groups' and 'overrides' must be mappings")
    matrix = ExpectedMatrix()
    enabled = raw.get("enabled_feature_flags", [])
    if isinstance(enabled, list):
        matrix.enabled_feature_flags = {str(x) for x in enabled}
    for group_name, entry in groups_raw.items():
        if not isinstance(entry, dict):
            raise DiffError(f"group {group_name!r} must be a mapping")
        min_role = str(entry.get("min_role", "")).strip()
        if min_role not in ROLE_RANK:
            raise DiffError(
                f"group {group_name!r} has invalid min_role {min_role!r}"
            )
        matrix.group_min_roles[str(group_name)] = min_role
        fields = entry.get("fields", [])
        if not isinstance(fields, list):
            raise DiffError(f"group {group_name!r} fields must be a list")
        for field_name in fields:
            fname = str(field_name)
            rule = _rule_from_entry(
                fname,
                entry,
                str(group_name),
                False,
                bool(entry.get("sensitive", False)),
            )
            existing = matrix.group_rules.get(fname)
            if existing is None or ROLE_RANK[rule.min_role] > ROLE_RANK[existing.min_role]:
                matrix.group_rules[fname] = rule
    for field_name, entry in overrides_raw.items():
        if isinstance(entry, str):
            entry = {"min_role": entry}
        if not isinstance(entry, dict):
            raise DiffError(f"override {field_name!r} must be a mapping")
        matrix.override_rules[str(field_name)] = _rule_from_entry(
            str(field_name),
            entry,
            "override",
            True,
            bool(entry.get("sensitive", False)),
        )
    if not matrix.group_rules and not matrix.override_rules:
        raise DiffError(f"expected matrix {p} defines no rules")
    return matrix


def _is_sensitive(field_name: str, rule: ExpectedRule) -> bool:
    if rule.sensitive:
        return True
    return bool(_SENSITIVE_NAME_RE.search(field_name)) or bool(
        _SENSITIVE_NAME_RE.search(rule.group)
    )


def _marker_present(result: Result, marker: str) -> bool:
    if not marker:
        return False
    body = result.response_body
    if body is None:
        return bool(result.fixture_marker_found)
    return marker in body


def _walk_nodes(value: Any) -> Iterable[dict[str, Any]]:
    """Yield dict nodes appearing inside any connection ``nodes``/``edges``."""
    if isinstance(value, dict):
        nodes = value.get("nodes")
        if isinstance(nodes, list):
            for item in nodes:
                if isinstance(item, dict):
                    yield item
        edges = value.get("edges")
        if isinstance(edges, list):
            for edge in edges:
                if isinstance(edge, dict) and isinstance(edge.get("node"), dict):
                    yield edge["node"]
        for child in value.values():
            yield from _walk_nodes(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_nodes(child)


_NESTED_INDICATORS: dict[str, str] = {
    "confidential": "confidential_issues",
    "masked": "ci_variables",
    "protected": "ci_variables",
}


def _nested_leak_detected(
    body: str, role: str, matrix: ExpectedMatrix
) -> dict[str, Any] | None:
    """Return evidence when nested connection nodes expose restricted objects."""
    if not body:
        return None
    try:
        parsed = json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return None
    role_rank = ROLE_RANK.get(role, 0)
    for node in _walk_nodes(parsed):
        for key, group_name in _NESTED_INDICATORS.items():
            if node.get(key) is True:
                min_role = matrix.group_min_roles.get(group_name)
                if min_role and role_rank < ROLE_RANK[min_role]:
                    return {
                        "indicator": key,
                        "required_role": min_role,
                        "group": group_name,
                        "node_excerpt": json.dumps(node, ensure_ascii=False)[:400],
                    }
    return None


def _excerpt(body: str | None, limit: int = 4000) -> str:
    if not body:
        return ""
    return redact(body[:limit])


def _make_flag(
    run_id: int,
    result: Result,
    rule: ExpectedRule,
    flag_class: str,
    severity: str,
    confirmed: bool,
    evidence: dict[str, Any],
) -> Flag:
    return Flag(
        run_id=run_id,
        field_name=result.field_name,
        role=result.role,
        flag_class=flag_class,
        severity=severity,
        confidence="confirmed" if confirmed else "candidate",
        evidence={
            "flag_class": flag_class,
            "severity": severity,
            "confidence": "confirmed" if confirmed else "candidate",
            "expected_role": rule.min_role,
            "group": rule.group,
            "http_status": result.http_status,
            "errors": list(result.errors),
            "response_sha256": result.response_sha256,
            "response_excerpt": _excerpt(result.response_body),
            **evidence,
        },
    )


def diff_results(
    results: list[Result],
    expected: ExpectedMatrix,
    run_id: int = 0,
    marker: str = "",
    queries_by_field: dict[str, QuerySpec] | None = None,
    enabled_feature_flags: Iterable[str] = (),
) -> list[Flag]:
    """Compare actual results against the expected matrix and rank flags.

    Inputs: Result rows (response_body populated for body inspection), loaded
    ExpectedMatrix, run id, fixture-unique marker, map of generated QuerySpecs
    (for exact query text and decoded global IDs), extra enabled feature flags.
    Output: ranked flags (critical first, confirmed before candidate).
    Failure modes: none for malformed response bodies; they simply yield no
    body-based evidence.
    """
    queries = queries_by_field or {}
    enabled_flags = set(expected.enabled_feature_flags) | set(enabled_feature_flags)
    rows_by_field: dict[str, list[Result]] = {}
    for result in results:
        rows_by_field.setdefault(result.field_name, []).append(result)

    flags: list[Flag] = []
    for result in results:
        rule = expected.resolve(result.field_name)
        marker_present = _marker_present(result, marker)
        error_text = " ".join(result.errors)
        error_has_marker = bool(marker) and marker in error_text
        query_spec = queries.get(result.field_name)
        query_text = query_spec.query if query_spec else ""
        base_evidence = {
            "query": query_text,
            "role": result.role,
            "data_present": result.data_present,
            "fixture_marker_found": marker_present,
        }
        if rule is None:
            if error_has_marker:
                dummy = ExpectedRule(
                    field_name=result.field_name,
                    min_role=result.role,
                    group="unmapped",
                )
                flags.append(
                    _make_flag(
                        run_id,
                        result,
                        dummy,
                        "ERROR_DATA_LEAK",
                        "high",
                        True,
                        {**base_evidence, "error_excerpt": redact(error_text[:2000])},
                    )
                )
            continue

        expected_rank = ROLE_RANK[rule.min_role]
        actual_rank = ROLE_RANK.get(result.role, 0)
        sensitive = _is_sensitive(result.field_name, rule)

        if error_has_marker:
            flags.append(
                _make_flag(
                    run_id,
                    result,
                    rule,
                    "ERROR_DATA_LEAK",
                    "high",
                    True,
                    {**base_evidence, "error_excerpt": redact(error_text[:2000])},
                )
            )
            continue

        if actual_rank < expected_rank:
            if result.data_present:
                decoded = query_spec.decoded_global_id if query_spec else None
                if decoded:
                    flags.append(
                        _make_flag(
                            run_id,
                            result,
                            rule,
                            "IDOR_CANDIDATE",
                            "high",
                            marker_present,
                            {
                                **base_evidence,
                                "decoded_global_id": decoded,
                                "also_qualifies_authz_leak": True,
                                "sensitive": sensitive,
                            },
                        )
                    )
                else:
                    flags.append(
                        _make_flag(
                            run_id,
                            result,
                            rule,
                            "AUTHZ_LEAK",
                            "critical" if sensitive else "high",
                            marker_present,
                            {**base_evidence, "sensitive": sensitive},
                        )
                    )
                continue
            peer_sees = any(
                peer.data_present
                and ROLE_RANK.get(peer.role, 0) >= expected_rank
                for peer in rows_by_field.get(result.field_name, [])
            )
            permission_error = bool(_PERMISSION_RE.search(error_text)) and not bool(
                _GENERIC_MISS_RE.search(error_text)
            )
            oracle = peer_sees and (result.http_status == 403 or permission_error)
            if oracle:
                flags.append(
                    _make_flag(
                        run_id,
                        result,
                        rule,
                        "EXISTENCE_ORACLE",
                        "medium",
                        marker_present,
                        {
                            **base_evidence,
                            "status_differential": result.http_status == 403,
                            "permission_error": permission_error,
                        },
                    )
                )
            continue

        if not result.data_present:
            continue

        nested = _nested_leak_detected(result.response_body or "", result.role, expected)
        if nested is not None:
            flags.append(
                _make_flag(
                    run_id,
                    result,
                    rule,
                    "NESTED_LEAK",
                    "high",
                    marker_present,
                    {**base_evidence, **nested, "sensitive": sensitive},
                )
            )
            continue

        if rule.feature_flag and rule.feature_flag not in enabled_flags:
            flags.append(
                _make_flag(
                    run_id,
                    result,
                    rule,
                    "FLAG_OFF_LEAK",
                    "medium",
                    marker_present,
                    {
                        **base_evidence,
                        "feature_flag": rule.feature_flag,
                        "flag_enabled": False,
                    },
                )
            )

    def rank_key(flag: Flag) -> tuple[int, int, int, str, int, str]:
        return (
            SEVERITY_ORDER.get(flag.severity, 9),
            0 if flag.confidence == "confirmed" else 1,
            CLASS_ORDER.get(flag.flag_class, 9),
            flag.field_name,
            ROLE_RANK.get(flag.role, 99),
            flag.flag_class,
        )

    flags.sort(key=rank_key)
    for idx, flag in enumerate(flags, start=1):
        flag.rank = idx
        flag.evidence["rank"] = idx
    return flags
