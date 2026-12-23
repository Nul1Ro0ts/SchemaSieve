"""Dataclasses crossing module boundaries.

All structures are JSON-serializable through ``to_dict`` / ``from_dict`` where
they are persisted to disk or SQLite.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class ArgSpec:
    """One GraphQL field argument, already unwrapped to its leaf type.

    Attributes:
        name: Argument name as written in GraphQL.
        kind: Leaf kind (SCALAR, ENUM, INPUT_OBJECT, OBJECT, ...).
        type_name: Leaf type name, e.g. ``String`` or ``IssueID``.
        required: True when the outer type was NON_NULL.
        is_list: True when any wrapper in the chain was LIST.
    """

    name: str
    kind: str
    type_name: str | None
    required: bool = False
    is_list: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dict; output is small and lossless for these fields."""
        return {
            "name": self.name,
            "kind": self.kind,
            "type_name": self.type_name,
            "required": self.required,
            "is_list": self.is_list,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ArgSpec":
        """Rebuild an ArgSpec from ``to_dict`` output; missing optional keys default."""
        return cls(
            name=str(data["name"]),
            kind=str(data.get("kind", "")),
            type_name=data.get("type_name"),
            required=bool(data.get("required", False)),
            is_list=bool(data.get("is_list", False)),
        )


@dataclass(slots=True)
class FieldSpec:
    """A GraphQL field with its arguments and unwrapped return type."""

    name: str
    args: list[ArgSpec]
    return_kind: str
    return_name: str | None
    is_deprecated: bool = False
    return_is_list: bool = False
    return_non_null: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dict."""
        return {
            "name": self.name,
            "args": [a.to_dict() for a in self.args],
            "return_kind": self.return_kind,
            "return_name": self.return_name,
            "is_deprecated": self.is_deprecated,
            "return_is_list": self.return_is_list,
            "return_non_null": self.return_non_null,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FieldSpec":
        """Rebuild a FieldSpec from introspection/HTTP cache JSON."""
        return cls(
            name=str(data["name"]),
            args=[ArgSpec.from_dict(a) for a in data.get("args", [])],
            return_kind=str(data.get("return_kind", "")),
            return_name=data.get("return_name"),
            is_deprecated=bool(data.get("is_deprecated", False)),
            return_is_list=bool(data.get("return_is_list", False)),
            return_non_null=bool(data.get("return_non_null", False)),
        )


@dataclass(slots=True)
class TypeSpec:
    """A named GraphQL type and its fields (empty for scalars/enums/unions)."""

    kind: str
    name: str
    fields: list[FieldSpec] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize type plus fields."""
        return {
            "kind": self.kind,
            "name": self.name,
            "fields": [f.to_dict() for f in self.fields],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TypeSpec":
        """Rebuild a TypeSpec from serialized schema JSON."""
        return cls(
            kind=str(data.get("kind", "")),
            name=str(data["name"]),
            fields=[FieldSpec.from_dict(f) for f in data.get("fields", [])],
        )


@dataclass(slots=True)
class SchemaModel:
    """Parsed GraphQL schema plus provenance and content hash."""

    types: dict[str, TypeSpec]
    query_type: str
    mutation_type: str | None
    source: str
    schema_hash: str

    def root_fields(self, operation: str = "query") -> list[FieldSpec]:
        """Return root fields for ``query`` or ``mutation``; unknown roots yield []."""
        root = self.query_type if operation == "query" else self.mutation_type
        if not root or root not in self.types:
            return []
        return list(self.types[root].fields)

    def get_type(self, name: str | None) -> TypeSpec | None:
        """Look up a type by name; returns None when absent or name is None."""
        if not name:
            return None
        return self.types.get(name)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full model for ``state/schema_parsed.json``."""
        return {
            "types": {k: v.to_dict() for k, v in self.types.items()},
            "query_type": self.query_type,
            "mutation_type": self.mutation_type,
            "source": self.source,
            "schema_hash": self.schema_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SchemaModel":
        """Load a model previously produced by ``to_dict``."""
        return cls(
            types={k: TypeSpec.from_dict(v) for k, v in data.get("types", {}).items()},
            query_type=str(data["query_type"]),
            mutation_type=data.get("mutation_type"),
            source=str(data.get("source", "unknown")),
            schema_hash=str(data.get("schema_hash", "")),
        )


@dataclass(slots=True)
class QuerySpec:
    """One generated GraphQL document for a root field, or a recorded skip."""

    field: str
    query: str
    skipped_reason: str | None
    depth: int
    arguments: dict[str, Any] = field(default_factory=dict)
    is_mutation: bool = False
    decoded_global_id: dict[str, Any] | None = None

    @property
    def runnable(self) -> bool:
        """True only when the spec has a query and no skip reason."""
        return self.skipped_reason is None and bool(self.query.strip())

    def to_dict(self) -> dict[str, Any]:
        """Serialize for ``state/queries.json`` (superset of required keys)."""
        return {
            "field": self.field,
            "query": self.query,
            "skipped_reason": self.skipped_reason,
            "depth": self.depth,
            "arguments": self.arguments,
            "is_mutation": self.is_mutation,
            "decoded_global_id": self.decoded_global_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "QuerySpec":
        """Rebuild QuerySpec from ``queries.json`` entry."""
        return cls(
            field=str(data["field"]),
            query=str(data.get("query") or ""),
            skipped_reason=data.get("skipped_reason"),
            depth=int(data.get("depth", 0)),
            arguments=dict(data.get("arguments") or {}),
            is_mutation=bool(data.get("is_mutation", False)),
            decoded_global_id=data.get("decoded_global_id"),
        )


@dataclass(slots=True)
class Result:
    """Outcome of executing one query under one role."""

    field_name: str
    role: str
    http_status: int
    data_present: bool
    fixture_marker_found: bool
    errors: list[str]
    elapsed_ms: float
    response_sha256: str
    response_body: str | None = None
    run_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize result for evidence/JSON dumps (body included when loaded)."""
        return {
            "field_name": self.field_name,
            "role": self.role,
            "http_status": self.http_status,
            "data_present": self.data_present,
            "fixture_marker_found": self.fixture_marker_found,
            "errors": list(self.errors),
            "elapsed_ms": self.elapsed_ms,
            "response_sha256": self.response_sha256,
            "response_body": self.response_body,
            "run_id": self.run_id,
        }


@dataclass(slots=True)
class Flag:
    """One authorization finding candidate."""

    run_id: int
    field_name: str
    role: str
    flag_class: str
    severity: str
    confidence: str
    evidence: dict[str, Any]
    rank: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize flag including rank for report ordering."""
        return {
            "run_id": self.run_id,
            "field_name": self.field_name,
            "role": self.role,
            "flag_class": self.flag_class,
            "severity": self.severity,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "rank": self.rank,
        }


@dataclass(slots=True)
class ExpectedRule:
    """Expected minimum role for a field, after flattening the matrix YAML."""

    field_name: str
    min_role: str
    group: str
    feature_flag: str | None = None
    sensitive: bool = False
    is_override: bool = False


@dataclass(slots=True)
class RunRecord:
    """Row of the ``runs`` table."""

    id: int
    started_at: str
    finished_at: str | None
    schema_hash: str
    config_hash: str
