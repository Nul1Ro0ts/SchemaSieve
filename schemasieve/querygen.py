"""Schema walker that turns every root field into a minimal valid query.

Selection policy (kept intentionally minimal so queries stay inside GitLab's
default complexity budget):

- Scalars / enums: field name only.
- Objects / interfaces at remaining depth 0: ``{ id <one scalar> }``.
- Objects / interfaces at remaining depth > 0: id, one marker-friendly scalar,
  sensitive indicator scalars, plus up to ``max_nested_fields`` nested
  object/connection fields (connections are prioritized).
- Connections (return type exposes ``nodes``): ``{ nodes { ... } }`` with
  ``first: 1`` where the field accepts ``first``.
- ``seen`` is tracked per branch; a nested type already on the branch is cut.
- Root fields with a required (NON_NULL) argument that has no fixture value are
  skipped with a recorded reason. Mutations are skipped unless opt-in AND
  allowlisted.
"""

from __future__ import annotations

import json
from typing import Any

from .fixtures import FixtureMap, decode_global_id
from .models import ArgSpec, FieldSpec, QuerySpec, SchemaModel, TypeSpec

PREFERRED_SCALARS: tuple[str, ...] = (
    "title",
    "name",
    "value",
    "fullPath",
    "path",
    "username",
    "message",
    "description",
)

INDICATOR_SCALARS: frozenset[str] = frozenset(
    {"confidential", "masked", "protected", "hidden", "private", "visibility", "admin"}
)

CONNECTION_PRIORITY: tuple[str, ...] = (
    "issues",
    "mergeRequests",
    "members",
    "variables",
    "jobs",
    "snippets",
    "packages",
    "auditEvents",
    "pipelines",
    "notes",
    "discussions",
)

LEAF_KINDS = frozenset({"SCALAR", "ENUM"})


class QueryGenError(Exception):
    """Raised when query generation cannot proceed (bad parameters/schema)."""


def _format_value(value: Any) -> str:
    """Render a Python scalar as a GraphQL literal (strings JSON-quoted)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _field_args(
    field: FieldSpec,
    fixtures: FixtureMap,
    include_first: bool,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Resolve query arguments for a field.

    Returns ``(args, missing_required)``. ``args`` is None only when required
    arguments are missing. Optional arguments are omitted except ``first: 1``
    for connections that accept ``first``.
    """
    args: dict[str, Any] = {}
    missing: list[str] = []
    for arg in field.args:
        if arg.required:
            value = fixtures.arg_value(arg.name, field.name)
            if value is None:
                missing.append(arg.name)
            else:
                args[arg.name] = value
    if missing:
        return None, missing
    if include_first and "first" not in args:
        for arg in field.args:
            if arg.name == "first" and not arg.required:
                args["first"] = 1
                break
    return args, []


def _render_args(args: dict[str, Any]) -> str:
    if not args:
        return ""
    parts = [f"{name}: {_format_value(value)}" for name, value in args.items()]
    return "(" + ", ".join(parts) + ")"


class QueryGenerator:
    """Walks a SchemaModel and emits one QuerySpec per root field."""

    def __init__(
        self,
        schema: SchemaModel,
        fixtures: FixtureMap,
        depth: int = 2,
        max_root_fields: int = 0,
        max_nested_fields: int = 8,
        include_mutations: bool = False,
        allowlist: set[str] | None = None,
    ) -> None:
        """Store schema, fixture map and generation limits.

        Failure modes: QueryGenError when depth is negative or schema has no
        query root type.
        """
        if depth < 0:
            raise QueryGenError("depth must be >= 0")
        if not schema.query_type or schema.query_type not in schema.types:
            raise QueryGenError(
                f"schema has no query root type ({schema.query_type!r})"
            )
        self.schema = schema
        self.fixtures = fixtures
        self.depth = depth
        self.max_root_fields = max(0, int(max_root_fields))
        self.max_nested_fields = max(0, int(max_nested_fields))
        self.include_mutations = include_mutations
        self.allowlist = set(allowlist or ())

    def _is_leaf(self, field: FieldSpec) -> bool:
        return field.return_kind in LEAF_KINDS

    def _target_type(self, field: FieldSpec) -> TypeSpec | None:
        return self.schema.get_type(field.return_name)

    def _nodes_field(self, type_spec: TypeSpec | None) -> FieldSpec | None:
        if type_spec is None or type_spec.kind not in {"OBJECT", "INTERFACE"}:
            return None
        for f in type_spec.fields:
            if f.name == "nodes":
                return f
        return None

    def _is_satisfiable(self, field: FieldSpec) -> bool:
        if field.name.startswith("__"):
            return False
        for arg in field.args:
            if arg.required and self.fixtures.arg_value(arg.name, field.name) is None:
                return False
        return True

    def _pick_scalars(self, fields: list[FieldSpec], depth: int) -> list[FieldSpec]:
        candidates = [
            f
            for f in fields
            if self._is_leaf(f) and f.name != "id" and self._is_satisfiable(f)
        ]
        non_dep = [f for f in candidates if not f.is_deprecated] or candidates
        by_name = {f.name: f for f in non_dep}
        picked: list[FieldSpec] = []
        for preferred in PREFERRED_SCALARS:
            if preferred in by_name:
                picked.append(by_name[preferred])
                break
        if not picked and non_dep:
            picked.append(non_dep[0])
        if depth > 0:
            for f in non_dep:
                if f.name in INDICATOR_SCALARS and f not in picked:
                    picked.append(f)
        return picked

    def _nested_candidates(
        self, fields: list[FieldSpec], seen: frozenset[str]
    ) -> list[FieldSpec]:
        out: list[FieldSpec] = []
        for field in fields:
            if self._is_leaf(field) or field.name.startswith("__"):
                continue
            if not self._is_satisfiable(field):
                continue
            target = self._target_type(field)
            if target is None:
                continue
            if target.kind == "UNION":
                if target.name in seen:
                    continue
                out.append(field)
                continue
            if target.name in seen:
                continue
            nodes = self._nodes_field(target)
            if nodes is not None:
                if not nodes.return_name or nodes.return_name in seen:
                    continue
                if self.schema.get_type(nodes.return_name) is None:
                    continue
            out.append(field)

        def sort_key(f: FieldSpec) -> tuple[int, int, int]:
            target = self._target_type(f)
            conn = self._nodes_field(target) is not None
            if conn:
                try:
                    prio = CONNECTION_PRIORITY.index(f.name)
                except ValueError:
                    prio = len(CONNECTION_PRIORITY)
                return (0, prio, fields.index(f))
            return (1, 0, fields.index(f))

        out.sort(key=sort_key)
        if self.max_nested_fields and len(out) > self.max_nested_fields:
            out = out[: self.max_nested_fields]
        return out

    def _render_selection(
        self,
        type_name: str,
        depth: int,
        seen: frozenset[str],
        used_args: list[dict[str, Any]],
    ) -> str:
        type_spec = self.schema.get_type(type_name)
        if type_spec is None or type_spec.kind == "UNION":
            return "__typename"
        branch_seen = seen | {type_name}
        fields = [f for f in type_spec.fields if not f.name.startswith("__")]

        parts: list[str] = []
        id_field = next(
            (
                f
                for f in fields
                if f.name == "id" and self._is_leaf(f) and self._is_satisfiable(f)
            ),
            None,
        )
        if id_field is not None:
            parts.append(self._render_field(id_field, 0, branch_seen, used_args))

        for scalar in self._pick_scalars(fields, depth):
            parts.append(self._render_field(scalar, 0, branch_seen, used_args))

        if depth > 0:
            for nested in self._nested_candidates(fields, branch_seen):
                parts.append(
                    self._render_field(nested, depth - 1, branch_seen, used_args)
                )

        if not parts:
            return "__typename"
        return " ".join(parts)

    def _render_field(
        self,
        field: FieldSpec,
        child_depth: int,
        seen: frozenset[str],
        used_args: list[dict[str, Any]],
    ) -> str:
        target = self._target_type(field)
        nodes = self._nodes_field(target)
        is_conn = nodes is not None
        args, _missing = _field_args(field, self.fixtures, include_first=is_conn)
        if args is None:
            return f"{field.name} {{ __typename }}"
        used_args.append(args)
        if self._is_leaf(field):
            return f"{field.name}{_render_args(args)}"
        if field.return_kind == "UNION" or target is None:
            return f"{field.name}{_render_args(args)} {{ __typename }}"
        if is_conn and nodes is not None:
            element_name = nodes.return_name
            if not element_name:
                return f"{field.name}{_render_args(args)} {{ __typename }}"
            element_type = self.schema.get_type(element_name)
            if element_type is not None and element_type.kind in LEAF_KINDS:
                return f"{field.name}{_render_args(args)} {{ nodes }}"
            if element_name in seen:
                return f"{field.name}{_render_args(args)} {{ __typename }}"
            inner = self._render_selection(
                element_name, child_depth, seen | {target.name}, used_args
            )
            return f"{field.name}{_render_args(args)} {{ nodes {{ {inner} }} }}"
        if field.return_name in seen:
            return f"{field.name}{_render_args(args)} {{ __typename }}"
        inner = self._render_selection(
            field.return_name or "", child_depth, seen, used_args
        )
        return f"{field.name}{_render_args(args)} {{ {inner} }}"

    def _first_gid(self, used_args: list[dict[str, Any]]) -> dict[str, Any] | None:
        for args in used_args:
            for name, value in args.items():
                if name != "id" or not isinstance(value, str):
                    continue
                decoded = decode_global_id(value)
                if decoded is not None:
                    return {**decoded, "arg": name}
        return None

    def _generate_root(
        self, field: FieldSpec, operation: str, depth: int
    ) -> QuerySpec:
        is_mutation = operation == "mutation"
        if field.name.startswith("__"):
            return QuerySpec(
                field=field.name,
                query="",
                skipped_reason="introspection meta-field",
                depth=depth,
                is_mutation=is_mutation,
            )
        target = self._target_type(field)
        nodes = self._nodes_field(target)
        is_conn = nodes is not None
        args, missing = _field_args(field, self.fixtures, include_first=is_conn)
        if args is None:
            return QuerySpec(
                field=field.name,
                query="",
                skipped_reason="missing required argument: " + ", ".join(missing),
                depth=depth,
                is_mutation=is_mutation,
            )
        used_args: list[dict[str, Any]] = [args]
        rendered_args = _render_args(args)
        if self._is_leaf(field):
            selection = ""
        elif field.return_kind == "UNION" or target is None:
            selection = " { __typename }"
        elif is_conn and nodes is not None:
            element_name = nodes.return_name
            if not element_name:
                selection = " { __typename }"
            else:
                element_type = self.schema.get_type(element_name)
                if element_type is not None and element_type.kind in LEAF_KINDS:
                    selection = " { nodes }"
                else:
                    inner = self._render_selection(
                        element_name, depth, frozenset({target.name}), used_args
                    )
                    selection = f" {{ nodes {{ {inner} }} }}"
        else:
            inner = self._render_selection(
                field.return_name or "", depth, frozenset(), used_args
            )
            selection = f" {{ {inner} }}"
        query = f"{operation} {{ {field.name}{rendered_args}{selection} }}"
        return QuerySpec(
            field=field.name,
            query=query,
            skipped_reason=None,
            depth=depth,
            arguments=dict(args),
            is_mutation=is_mutation,
            decoded_global_id=self._first_gid(used_args),
        )

    def generate(self) -> list[QuerySpec]:
        """Generate QuerySpecs for all query and mutation root fields.

        Output: list in schema order; identical query strings are deduplicated
        (later duplicates become skipped entries with reason "duplicate query").
        Failure modes: none beyond constructor validation.
        """
        specs: list[QuerySpec] = []
        seen_queries: set[str] = set()
        query_fields = self.schema.root_fields("query")
        if self.max_root_fields:
            query_fields = query_fields[: self.max_root_fields]
        for field in query_fields:
            spec = self._generate_root(field, "query", self.depth)
            if spec.runnable and spec.query in seen_queries:
                spec = QuerySpec(
                    field=spec.field,
                    query="",
                    skipped_reason="duplicate query",
                    depth=self.depth,
                    arguments=spec.arguments,
                    is_mutation=False,
                )
            if spec.runnable:
                seen_queries.add(spec.query)
            specs.append(spec)
        mutation_fields = self.schema.root_fields("mutation")
        for field in mutation_fields:
            if not self.include_mutations:
                specs.append(
                    QuerySpec(
                        field=field.name,
                        query="",
                        skipped_reason="mutations disabled (opt-in required)",
                        depth=self.depth,
                        is_mutation=True,
                    )
                )
                continue
            if field.name not in self.allowlist:
                specs.append(
                    QuerySpec(
                        field=field.name,
                        query="",
                        skipped_reason="mutation not in allowlist",
                        depth=self.depth,
                        is_mutation=True,
                    )
                )
                continue
            spec = self._generate_root(field, "mutation", self.depth)
            if spec.runnable and spec.query in seen_queries:
                spec = QuerySpec(
                    field=spec.field,
                    query="",
                    skipped_reason="duplicate query",
                    depth=self.depth,
                    arguments=spec.arguments,
                    is_mutation=True,
                )
            if spec.runnable:
                seen_queries.add(spec.query)
            specs.append(spec)
        return specs


def generate_queries(
    schema: SchemaModel,
    fixtures: FixtureMap,
    depth: int = 2,
    max_root_fields: int = 0,
    max_nested_fields: int = 8,
    include_mutations: bool = False,
    allowlist: set[str] | None = None,
) -> list[QuerySpec]:
    """Convenience wrapper around QueryGenerator.

    Inputs: parsed schema, fixture map, depth/limits, mutation opt-in and
    allowlist. Output: list of QuerySpec (runnable + skipped entries).
    Failure modes: QueryGenError on invalid depth or missing query root.
    """
    return QueryGenerator(
        schema=schema,
        fixtures=fixtures,
        depth=depth,
        max_root_fields=max_root_fields,
        max_nested_fields=max_nested_fields,
        include_mutations=include_mutations,
        allowlist=allowlist,
    ).generate()


def dedupe_queries(specs: list[QuerySpec]) -> list[QuerySpec]:
    """Return specs with identical runnable query strings reduced to the first.

    Later duplicates are converted to skipped entries so no query text is lost
    from the audit trail while state/queries.json never repeats a query string.
    Failure modes: none.
    """
    seen: set[str] = set()
    out: list[QuerySpec] = []
    for spec in specs:
        if not spec.runnable:
            out.append(spec)
            continue
        if spec.query in seen:
            out.append(
                QuerySpec(
                    field=spec.field,
                    query="",
                    skipped_reason="duplicate query",
                    depth=spec.depth,
                    arguments=spec.arguments,
                    is_mutation=spec.is_mutation,
                    decoded_global_id=spec.decoded_global_id,
                )
            )
            continue
        seen.add(spec.query)
        out.append(spec)
    return out
