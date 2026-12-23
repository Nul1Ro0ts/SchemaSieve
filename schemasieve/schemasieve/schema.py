"""GitLab GraphQL introspection ingest with an SDL fallback parser.

Primary path: POST a depth-4 introspection query to the GraphQL endpoint.
Fallback path: when the response carries GraphQL errors (or no schema), fetch
the published SDL from the gitlab-org/gitlab docs path and parse it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import random
import time
from pathlib import Path
from typing import Any

import httpx

from .models import ArgSpec, FieldSpec, SchemaModel, TypeSpec

LOG = logging.getLogger(__name__)

SDL_URLS: tuple[str, ...] = (
    "https://gitlab.com/gitlab-org/gitlab/-/raw/master/doc/api/graphql/reference/gitlab_schema.graphql",
    "https://gitlab.com/gitlab-org/gitlab/-/raw/main/doc/api/graphql/reference/gitlab_schema.graphql",
)

_TYPE_REF = (
    "kind name ofType { kind name ofType { kind name ofType { kind name "
    "ofType { kind name } } } }"
)

INTROSPECTION_QUERY = f"""
query IntrospectionQuery {{
  __schema {{
    queryType {{ name }}
    mutationType {{ name }}
    types {{
      kind
      name
      fields(includeDeprecated: true) {{
        name
        args {{ name type {{ {_TYPE_REF} }} }}
        type {{ {_TYPE_REF} }}
        isDeprecated
      }}
    }}
  }}
}}
""".strip()


class SchemaError(Exception):
    """Raised when neither introspection nor the SDL fallback yields a schema."""


def _sleep_backoff(attempt: int) -> None:
    time.sleep((2**attempt) + random.uniform(0, 0.5))


def unwrap(type_dict: dict[str, Any] | None) -> tuple[str, str | None]:
    """Peel ``ofType`` chains to the leaf type.

    Inputs: an introspection type object such as ``{"kind": "NON_NULL", ...}``.
    Output: ``(leaf_kind, leaf_name)``; missing pieces become ``""`` / None.
    Failure modes: none; cycles are bounded by a visited guard.
    """
    seen: set[int] = set()
    node = type_dict
    while isinstance(node, dict) and node.get("kind") in {
        "NON_NULL",
        "LIST",
    }:
        if id(node) in seen:
            break
        seen.add(id(node))
        node = node.get("ofType")
    if not isinstance(node, dict):
        return "", None
    return str(node.get("kind") or ""), node.get("name")


def _wrapper_flags(type_dict: dict[str, Any] | None) -> tuple[bool, bool]:
    """Return ``(is_list, is_non_null)`` from the wrapper chain."""
    is_list = False
    node = type_dict
    guard = 0
    while isinstance(node, dict) and node.get("kind") in {"NON_NULL", "LIST"} and guard < 16:
        guard += 1
        if node.get("kind") == "LIST":
            is_list = True
        node = node.get("ofType")
    outer_non_null = bool(
        isinstance(type_dict, dict) and type_dict.get("kind") == "NON_NULL"
    )
    return is_list, outer_non_null


def _arg_from_raw(raw: dict[str, Any]) -> ArgSpec:
    type_dict = raw.get("type")
    kind, name = unwrap(type_dict)
    is_list, non_null = _wrapper_flags(type_dict)
    return ArgSpec(
        name=str(raw.get("name", "")),
        kind=kind,
        type_name=name,
        required=non_null,
        is_list=is_list,
    )


def _field_from_raw(raw: dict[str, Any]) -> FieldSpec:
    type_dict = raw.get("type")
    kind, name = unwrap(type_dict)
    is_list, non_null = _wrapper_flags(type_dict)
    return FieldSpec(
        name=str(raw.get("name", "")),
        args=[_arg_from_raw(a) for a in (raw.get("args") or [])],
        return_kind=kind,
        return_name=name,
        is_deprecated=bool(raw.get("isDeprecated", False)),
        return_is_list=is_list,
        return_non_null=non_null,
    )


def build_schema_model(introspection: dict[str, Any]) -> SchemaModel:
    """Convert an introspection ``data`` payload into a SchemaModel.

    Inputs: dict shaped like ``{"__schema": {...}}`` (the ``data`` field).
    Output: SchemaModel with hash over canonical JSON.
    Failure modes: SchemaError when ``__schema``/``types`` is missing.
    """
    schema = introspection.get("__schema")
    if not isinstance(schema, dict) or not isinstance(schema.get("types"), list):
        raise SchemaError("introspection payload has no __schema.types")
    query_type = (schema.get("queryType") or {}).get("name")
    if not query_type:
        raise SchemaError("introspection payload has no queryType.name")
    mutation_type = (schema.get("mutationType") or {}).get("name")
    types: dict[str, TypeSpec] = {}
    for raw_type in schema["types"]:
        if not isinstance(raw_type, dict) or not raw_type.get("name"):
            continue
        name = str(raw_type["name"])
        kind = str(raw_type.get("kind") or "")
        fields = [
            _field_from_raw(f)
            for f in (raw_type.get("fields") or [])
            if isinstance(f, dict) and f.get("name")
        ]
        types[name] = TypeSpec(kind=kind, name=name, fields=fields)
    canonical = json.dumps(introspection, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return SchemaModel(
        types=types,
        query_type=str(query_type),
        mutation_type=str(mutation_type) if mutation_type else None,
        source="introspection",
        schema_hash=digest,
    )


_PUNCT = set("{}()[]:=@!|&")
_DEF_KEYWORDS = {
    "schema",
    "type",
    "interface",
    "union",
    "enum",
    "input",
    "scalar",
    "directive",
    "extend",
}


def _tokenize_sdl(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n,\ufeff":
            i += 1
            continue
        if ch == "#":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == '"':
            if text.startswith('"""', i):
                end = text.find('"""', i + 3)
                if end == -1:
                    end = n
                tokens.append(("STRING", text[i : end + 3]))
                i = end + 3
                continue
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            tokens.append(("STRING", text[i : j + 1]))
            i = j + 1
            continue
        if ch in _PUNCT:
            tokens.append(("PUNCT", ch))
            i += 1
            continue
        if ch == "." and text.startswith("...", i):
            tokens.append(("PUNCT", "..."))
            i += 3
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            tokens.append(("NAME", text[i:j]))
            i = j
            continue
        if ch.isdigit() or ch == "-":
            j = i + 1
            while j < n and (text[j].isdigit() or text[j] in ".eE+-"):
                j += 1
            tokens.append(("VALUE", text[i:j]))
            i = j
            continue
        tokens.append(("VALUE", ch))
        i += 1
    return tokens


class _SdlParser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.toks = tokens
        self.pos = 0

    def peek(self, offset: int = 0) -> tuple[str, str] | None:
        idx = self.pos + offset
        return self.toks[idx] if 0 <= idx < len(self.toks) else None

    def pop(self) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            return ("EOF", "")
        self.pos += 1
        return tok

    def accept(self, value: str) -> bool:
        tok = self.peek()
        if tok and tok[1] == value:
            self.pos += 1
            return True
        return False

    def skip_descriptions(self) -> None:
        while True:
            tok = self.peek()
            if tok and tok[0] == "STRING":
                self.pos += 1
            else:
                return

    def skip_balanced(self, open_ch: str, close_ch: str) -> None:
        if not self.accept(open_ch):
            return
        depth = 1
        while depth > 0:
            tok = self.pop()
            if tok[0] == "EOF":
                return
            if tok[1] == open_ch:
                depth += 1
            elif tok[1] == close_ch:
                depth -= 1

    def skip_directives(self) -> list[str]:
        names: list[str] = []
        while True:
            tok = self.peek()
            if not tok or tok[1] != "@":
                break
            self.pop()
            name_tok = self.pop()
            names.append(name_tok[1])
            nxt = self.peek()
            if nxt and nxt[1] == "(":
                self.skip_balanced("(", ")")
        return names

    def parse_type_ref(self) -> dict[str, Any]:
        tok = self.peek()
        if tok and tok[1] == "[":
            self.pop()
            inner = self.parse_type_ref()
            self.accept("]")
            node: dict[str, Any] = {"kind": "LIST", "name": None, "ofType": inner}
        else:
            name_tok = self.pop()
            node = {"kind": "OBJECT", "name": name_tok[1], "ofType": None}
        if self.accept("!"):
            node = {"kind": "NON_NULL", "name": None, "ofType": node}
        return node

    def parse_args(self) -> list[dict[str, Any]]:
        args: list[dict[str, Any]] = []
        if not self.accept("("):
            return args
        while True:
            self.skip_descriptions()
            tok = self.peek()
            if tok is None or tok[1] == ")":
                break
            if tok[1] == "(":
                self.skip_balanced("(", ")")
                continue
            name = self.pop()[1]
            if not self.accept(":"):
                continue
            type_ref = self.parse_type_ref()
            if self.accept("="):
                nxt = self.peek()
                if nxt and nxt[1] in {"[", "{"}:
                    self.skip_balanced(nxt[1], "]" if nxt[1] == "[" else "}")
                elif nxt and nxt[1] == "$":
                    self.pop()
                    self.pop()
                elif nxt:
                    self.pop()
            self.skip_directives()
            args.append({"name": name, "type": type_ref})
            if self.accept(")"):
                break
        return args

    def parse_fields(self) -> list[dict[str, Any]]:
        fields: list[dict[str, Any]] = []
        if not self.accept("{"):
            return fields
        while True:
            self.skip_descriptions()
            tok = self.peek()
            if tok is None:
                break
            if tok[1] == "}":
                self.pop()
                break
            if tok[0] != "NAME":
                self.pop()
                continue
            name = self.pop()[1]
            args = self.parse_args() if (self.peek() or ("", ""))[1] == "(" else []
            if not self.accept(":"):
                continue
            type_ref = self.parse_type_ref()
            directives = self.skip_directives()
            fields.append(
                {
                    "name": name,
                    "args": args,
                    "type": type_ref,
                    "isDeprecated": "deprecated" in directives,
                }
            )
        return fields

    def skip_directive_definition(self) -> None:
        self.pop()
        self.accept("@")
        if self.peek() and self.peek()[0] == "NAME":
            self.pop()
        if self.peek() and self.peek()[1] == "(":
            self.skip_balanced("(", ")")
        while True:
            tok = self.peek()
            if tok is None:
                return
            if tok[0] == "NAME" and tok[1] in _DEF_KEYWORDS:
                return
            self.pop()

    def parse(self) -> tuple[dict[str, TypeSpec], str | None, str | None]:
        types: dict[str, TypeSpec] = {}
        query_type: str | None = None
        mutation_type: str | None = None
        schema_ops: dict[str, str] = {}
        while True:
            tok = self.peek()
            if tok is None:
                break
            if tok[0] != "NAME":
                self.pop()
                continue
            keyword = tok[1]
            if keyword == "extend":
                self.pop()
                continue
            if keyword == "schema":
                self.pop()
                self.skip_directives()
                if self.accept("{"):
                    while True:
                        t = self.peek()
                        if t is None:
                            break
                        if t[1] == "}":
                            self.pop()
                            break
                        op_name = self.pop()[1]
                        if self.accept(":"):
                            type_name = self.pop()[1]
                            schema_ops[op_name] = type_name
                        elif op_name in {"{", "}"}:
                            continue
                    continue
                continue
            if keyword == "directive":
                self.skip_directive_definition()
                continue
            if keyword in {"type", "interface", "input"}:
                self.pop()
                self.skip_descriptions()
                name_tok = self.pop()
                if name_tok[0] != "NAME":
                    continue
                name = name_tok[1]
                while True:
                    t = self.peek()
                    if t is None:
                        break
                    if t[1] == "{":
                        break
                    if t[1] == "@":
                        self.skip_directives()
                        continue
                    if t[1] in {"implements", "&"}:
                        self.pop()
                        continue
                    if t[0] == "NAME":
                        self.pop()
                        continue
                    self.pop()
                fields_raw = self.parse_fields() if (self.peek() or ("", ""))[1] == "{" else []
                parsed_fields = [_field_from_raw(f) for f in fields_raw]
                kind = {"type": "OBJECT", "interface": "INTERFACE", "input": "INPUT_OBJECT"}[keyword]
                existing = types.get(name)
                if existing:
                    existing.fields.extend(parsed_fields)
                else:
                    types[name] = TypeSpec(kind=kind, name=name, fields=parsed_fields)
                continue
            if keyword in {"enum", "scalar", "union"}:
                self.pop()
                self.skip_descriptions()
                name_tok = self.pop()
                if name_tok[0] != "NAME":
                    continue
                name = name_tok[1]
                kind = {"enum": "ENUM", "scalar": "SCALAR", "union": "UNION"}[keyword]
                if name not in types:
                    types[name] = TypeSpec(kind=kind, name=name, fields=[])
                if keyword == "enum":
                    self.skip_directives()
                    if self.peek() and self.peek()[1] == "{":
                        self.skip_balanced("{", "}")
                elif keyword == "union":
                    while True:
                        t = self.peek()
                        if t is None:
                            break
                        if t[0] == "NAME" and t[1] in _DEF_KEYWORDS:
                            break
                        self.pop()
                else:
                    self.skip_directives()
                continue
            self.pop()
        for type_spec in types.values():
            for field in type_spec.fields:
                self._refine_ref_field(field, types)
        query_type = schema_ops.get("query") or ("Query" if "Query" in types else None)
        mutation_type = schema_ops.get("mutation") or (
            "Mutation" if "Mutation" in types else None
        )
        return types, query_type, mutation_type

    @staticmethod
    def _refine_ref_field(field: FieldSpec, types: dict[str, TypeSpec]) -> None:
        builtin = {"String", "Int", "Float", "Boolean", "ID"}

        def leaf_kind(name: str | None) -> str | None:
            if not name:
                return None
            if name in types:
                return types[name].kind
            if name in builtin:
                return "SCALAR"
            return None

        if field.return_name:
            refined = leaf_kind(field.return_name)
            if refined:
                field.return_kind = refined
        for arg in field.args:
            refined_arg = leaf_kind(arg.type_name)
            if refined_arg:
                arg.kind = refined_arg


def parse_sdl(text: str) -> SchemaModel:
    """Parse a GraphQL SDL document into a SchemaModel.

    Inputs: SDL text (gitlab_schema.graphql).
    Output: SchemaModel; hash over the SDL text.
    Failure modes: SchemaError when no Query type can be found.
    """
    tokens = _tokenize_sdl(text)
    types, query_type, mutation_type = _SdlParser(tokens).parse()
    if not query_type or query_type not in types:
        raise SchemaError("SDL fallback parsed no Query root type")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return SchemaModel(
        types=types,
        query_type=query_type,
        mutation_type=mutation_type,
        source="sdl",
        schema_hash=digest,
    )


def _post_with_retries(
    endpoint: str, token: str, timeout_s: float, max_attempts: int = 4
) -> httpx.Response:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        try:
            resp = httpx.post(
                endpoint,
                json={"query": INTROSPECTION_QUERY, "operationName": "IntrospectionQuery"},
                headers=headers,
                timeout=timeout_s,
            )
        except httpx.HTTPError as exc:
            last_exc = exc
            if attempt < max_attempts - 1:
                _sleep_backoff(attempt)
                continue
            raise SchemaError(f"introspection request failed: {exc}") from exc
        if resp.status_code == 429 or 500 <= resp.status_code < 600:
            if attempt < max_attempts - 1:
                _sleep_backoff(attempt)
                continue
        return resp
    raise SchemaError(f"introspection request failed: {last_exc}")


def _fetch_sdl(timeout_s: float) -> tuple[str, str]:
    last_error = "no SDL URL tried"
    for url in SDL_URLS:
        try:
            resp = httpx.get(url, timeout=timeout_s, follow_redirects=True)
        except httpx.HTTPError as exc:
            last_error = f"{url}: {exc}"
            continue
        if resp.status_code == 200 and "type Query" in resp.text:
            return resp.text, url
        last_error = f"{url}: HTTP {resp.status_code}"
    raise SchemaError(f"SDL fallback failed ({last_error})")


def _fetch_schema_artifacts(
    token: str,
    endpoint: str,
    timeout_s: float,
    allow_sdl_fallback: bool = True,
) -> tuple[SchemaModel, dict[str, Any] | None, str | None]:
    """Fetch schema and return (model, raw_introspection_data, sdl_text)."""
    resp = _post_with_retries(endpoint, token, timeout_s)
    intro_error = ""
    if resp.status_code == 200:
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            errors = payload.get("errors")
            if not errors and isinstance(payload.get("data"), dict):
                data = payload["data"]
                if isinstance(data.get("__schema"), dict):
                    model = build_schema_model(data)
                    LOG.info("schema source: introspection (%d types)", len(model.types))
                    return model, data, None
            intro_error = "; ".join(
                str(e.get("message", e)) if isinstance(e, dict) else str(e)
                for e in (errors or ["missing __schema"])
            )
    else:
        intro_error = f"HTTP {resp.status_code}"
    if not allow_sdl_fallback:
        raise SchemaError(f"introspection refused: {intro_error}")
    sdl_text, url = _fetch_sdl(timeout_s)
    model = parse_sdl(sdl_text)
    model.source = f"sdl:{url}"
    LOG.info(
        "schema source: SDL fallback %s (%d types) after introspection refusal: %s",
        url,
        len(model.types),
        intro_error,
    )
    return model, None, sdl_text


def fetch_schema(
    token: str,
    endpoint: str,
    timeout_s: float = 30.0,
    allow_sdl_fallback: bool = True,
) -> SchemaModel:
    """Fetch the live schema via introspection, falling back to the SDL dump.

    Inputs: optional bearer token (``""`` for anonymous), GraphQL endpoint,
    explicit request timeout, and whether the SDL fallback is permitted.
    Output: SchemaModel with source set to ``introspection`` or ``sdl:<url>``.
    Failure modes: SchemaError when the HTTP request fails after retries or
    introspection is refused and no SDL URL yields a parseable schema.
    """
    model, _raw, _sdl = _fetch_schema_artifacts(
        token, endpoint, timeout_s, allow_sdl_fallback=allow_sdl_fallback
    )
    return model


def schema_dir(state_dir: str | Path) -> Path:
    """Return the schema state directory path (pure helper)."""
    return Path(state_dir)


def save_schema(
    state_dir: str | Path,
    model: SchemaModel,
    raw_introspection: dict[str, Any] | None = None,
    sdl_text: str | None = None,
) -> None:
    """Persist schema JSON files under the state directory.

    Writes ``schema_parsed.json`` always, ``schema.json`` raw introspection
    when supplied, and ``schema.graphql`` when the SDL fallback was used.
    Inputs: state dir, model, optional raw introspection/SDL.
    Failure modes: OSError on write failure.
    """
    base = schema_dir(state_dir)
    base.mkdir(parents=True, exist_ok=True)
    if raw_introspection is not None:
        raw_text = json.dumps(raw_introspection, sort_keys=True, separators=(",", ":"))
        (base / "schema.json").write_text(raw_text, encoding="utf-8")
    else:
        marker = {
            "source": model.source,
            "schema_hash": model.schema_hash,
        }
        (base / "schema.json").write_text(
            json.dumps(marker, indent=2, sort_keys=True), encoding="utf-8"
        )
    if sdl_text is not None:
        (base / "schema.graphql").write_text(sdl_text, encoding="utf-8")
    (base / "schema_parsed.json").write_text(
        json.dumps(model.to_dict(), ensure_ascii=False), encoding="utf-8"
    )


def load_schema(state_dir: str | Path) -> SchemaModel:
    """Load the parsed schema model from ``schema_parsed.json``.

    Inputs: state directory.
    Output: SchemaModel.
    Failure modes: FileNotFoundError / SchemaError when the model is absent or
    unreadable; caller should run ``schemasieve ingest`` first.
    """
    path = schema_dir(state_dir) / "schema_parsed.json"
    if not path.exists():
        raise SchemaError("schema_parsed.json not found; run 'schemasieve ingest' first")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SchemaError(f"cannot read parsed schema: {exc}") from exc
    return SchemaModel.from_dict(data)


def ingest_schema(
    state_dir: str | Path,
    token: str,
    endpoint: str,
    timeout_s: float = 30.0,
    force: bool = False,
) -> tuple[SchemaModel, bool]:
    """Idempotently fetch and persist the schema.

    Inputs: state dir, token, endpoint, timeout, force flag.
    Output: ``(model, fetched)`` where fetched is False when loaded from cache.
    Failure modes: SchemaError on fetch/parse failure, OSError on write.
    """
    existing = Path(state_dir) / "schema_parsed.json"
    if existing.exists() and not force:
        model = load_schema(state_dir)
        LOG.info("schema source: cached schema_parsed.json (%d types)", len(model.types))
        return model, False
    model, raw_introspection, sdl_text = _fetch_schema_artifacts(
        token, endpoint, timeout_s
    )
    save_schema(
        state_dir,
        model,
        raw_introspection=raw_introspection,
        sdl_text=sdl_text,
    )
    return model, True
