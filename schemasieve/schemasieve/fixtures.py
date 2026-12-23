"""Role tokens, fixture identifiers, config loading and token redaction.

Roles are fixed. Tokens come only from ``SCHEMASIEVE_TOKEN_<ROLE>`` env vars;
``anonymous`` never carries a token and ``outsider`` must be a real
authenticated non-member to prove cross-boundary isolation.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ROLES: tuple[str, ...] = (
    "anonymous",
    "outsider",
    "guest",
    "reporter",
    "developer",
    "maintainer",
    "owner",
)

ROLE_RANK: dict[str, int] = {role: idx for idx, role in enumerate(ROLES)}

TOKEN_ENV: dict[str, str] = {
    role: f"SCHEMASIEVE_TOKEN_{role.upper()}" for role in ROLES if role != "anonymous"
}

_GLPAT = re.compile(r"glpat-[A-Za-z0-9_\-]+")
_GID_RE = re.compile(r"^gid://gitlab/([A-Za-z0-9_]+)/(\d+)$")
_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

DEFAULT_CONFIG: dict[str, Any] = {
    "gitlab": {
        "endpoint": "https://gitlab.com/api/graphql",
        "fixture_project": "schemasieve-fixture/target",
        "fixture_group": "schemasieve-fixture",
        "request_timeout_s": 30,
        "min_interval_ms": 150,
    },
    "roles": {role: "${" + TOKEN_ENV[role] + "}" for role in ROLES if role != "anonymous"},
    "fixture_ids": {
        "issue_iid": 1,
        "merge_request_iid": 1,
        "snippet_id": 1,
        "pipeline_id": 1,
        "variable_key": "SCHEMASIEVE_VAR",
        "global_id": "gid://gitlab/Project/1",
        "marker": "",
    },
    "fixture_marker_env": "SCHEMASIEVE_FIXTURE_MARKER",
    "querygen": {
        "depth": 2,
        "max_root_fields": 0,
        "max_nested_fields": 8,
        "arg_overrides": {},
    },
}


class FixtureError(Exception):
    """Raised when role tokens or fixture identifiers are missing/invalid."""


class ConfigError(Exception):
    """Raised when config.yaml, expected matrix, or allowlist cannot be loaded."""


def redact(text: str) -> str:
    """Strip GitLab PATs and any currently-exported token values from text.

    Inputs: arbitrary text bound for logs, DB rows, response spool, or reports.
    Output: text with ``glpat-...`` (and known env token values) replaced by
    ``<REDACTED_TOKEN>``. Failure modes: none.
    """
    if not isinstance(text, str):
        text = str(text)
    out = _GLPAT.sub("<REDACTED_TOKEN>", text)
    for role, env_name in TOKEN_ENV.items():
        value = os.environ.get(env_name, "")
        if value and len(value) >= 8 and value in out:
            out = out.replace(value, "<REDACTED_TOKEN>")
    return out


def load_tokens() -> dict[str, str | None]:
    """Read role tokens from the fixed environment variables.

    Inputs: process environment.
    Output: mapping role -> token, with ``anonymous`` mapped to None.
    Failure modes: FixtureError naming every missing ``SCHEMASIEVE_TOKEN_*``
    variable in one line; FixtureError on empty token value.
    """
    tokens: dict[str, str | None] = {"anonymous": None}
    missing: list[str] = []
    empty: list[str] = []
    for role, env_name in TOKEN_ENV.items():
        value = os.environ.get(env_name)
        if value is None:
            missing.append(env_name)
        elif not value.strip():
            empty.append(env_name)
        else:
            tokens[role] = value.strip()
    if missing:
        raise FixtureError(
            "missing required token environment variable(s): " + ", ".join(missing)
        )
    if empty:
        raise FixtureError(
            "empty token environment variable(s): " + ", ".join(empty)
        )
    return {role: tokens.get(role) for role in ROLES}


def _resolve_env(value: Any, path: tuple[str, ...]) -> Any:
    if isinstance(value, dict):
        return {k: _resolve_env(v, path + (str(k),)) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_env(v, path) for v in value]
    if isinstance(value, str):
        def repl(match: re.Match[str]) -> str:
            var = match.group(1)
            found = os.environ.get(var)
            if found is None:
                if path and path[0] == "roles":
                    raise ConfigError(
                        f"missing required token environment variable: {var}"
                    )
                raise ConfigError(f"missing environment variable referenced by config: {var}")
            return found

        return _ENV_RE.sub(repl, value)
    return value


def _merge_defaults(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge_defaults(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: str | Path) -> dict[str, Any]:
    """Load config.yaml, merge documented defaults, resolve ${VAR} references.

    Inputs: path to YAML config.
    Output: nested dict with defaults filled and env interpolated.
    Failure modes: ConfigError when the file is missing/invalid, a referenced
    env var (including any role token) is unset, or required sections are wrong.
    """
    config_path = Path(path)
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config file {config_path}: {exc}") from exc
    try:
        loaded = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {config_path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ConfigError(f"config file {config_path} must contain a mapping")
    merged = _merge_defaults(DEFAULT_CONFIG, loaded)
    resolved = _resolve_env(merged, ())
    gitlab = resolved.get("gitlab")
    if not isinstance(gitlab, dict) or not gitlab.get("endpoint"):
        raise ConfigError("config.gitlab.endpoint is required")
    if not isinstance(resolved.get("fixture_ids"), dict):
        raise ConfigError("config.fixture_ids must be a mapping")
    if not isinstance(resolved.get("querygen"), dict):
        raise ConfigError("config.querygen must be a mapping")
    return resolved


def config_hash(config: dict[str, Any]) -> str:
    """Stable SHA-256 of the resolved config with secret values redacted.

    Inputs: resolved config dict.
    Output: hex digest safe to persist in the runs table.
    Failure modes: none.
    """
    canonical = json.dumps(config, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(redact(canonical).encode("utf-8")).hexdigest()


def encode_global_id(raw: str) -> str:
    """Return the base64 GitLab Global ID form of a ``gid://gitlab/...`` value.

    Inputs: raw gid string or an already-base64 gid.
    Output: base64 string. Failure modes: FixtureError on an invalid gid.
    """
    if decode_global_id(raw) is None:
        raise FixtureError(f"invalid GitLab global ID: {raw!r}")
    if _GID_RE.match(raw):
        return base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return raw


def decode_global_id(value: str) -> dict[str, Any] | None:
    """Decode a base64 (or raw) GitLab Global ID.

    Inputs: base64 gid string such as ``Z2lkOi8vZ2l0bGFiL1Byb2plY3QvMQ==``.
    Output: ``{"type": <Type>, "number": <int>, "gid": "gid://gitlab/..."}``
    or None when the input is not a GitLab global ID.
    Failure modes: none (invalid input yields None).
    """
    if not isinstance(value, str) or not value:
        return None
    candidate = value.strip()
    match = _GID_RE.match(candidate)
    if not match:
        try:
            padded = candidate + "=" * (-len(candidate) % 4)
            decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
        match = _GID_RE.match(decoded)
        if not match:
            return None
        candidate = decoded
    return {"type": match.group(1), "number": int(match.group(2)), "gid": candidate}


@dataclass(slots=True)
class FixtureMap:
    """Resolved fixture identifiers used for argument substitution and identity checks."""

    project_path: str
    group_path: str
    issue_iid: int
    merge_request_iid: int
    snippet_id: int
    pipeline_id: int
    variable_key: str
    project_global_id: str
    marker: str
    arg_overrides: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> "FixtureMap":
        """Build FixtureMap from a resolved config dict.

        Inputs: config with ``gitlab`` and ``fixture_ids`` sections.
        Output: FixtureMap with env-provided marker when configured.
        Failure modes: FixtureError on an invalid configured global ID.
        """
        gitlab = config.get("gitlab", {})
        ids = config.get("fixture_ids", {})
        marker = str(ids.get("marker") or "").strip()
        if not marker:
            marker_env = str(config.get("fixture_marker_env") or "SCHEMASIEVE_FIXTURE_MARKER")
            marker = os.environ.get(marker_env, "").strip()
        project_global_id = str(ids.get("global_id") or "gid://gitlab/Project/1")
        if decode_global_id(project_global_id) is None:
            raise FixtureError(f"invalid fixture_ids.global_id: {project_global_id!r}")
        raw_overrides = config.get("querygen", {}).get("arg_overrides", {})
        overrides = (
            {str(k): v for k, v in raw_overrides.items() if v is not None}
            if isinstance(raw_overrides, dict)
            else {}
        )
        return cls(
            project_path=str(gitlab.get("fixture_project", "schemasieve-fixture/target")),
            group_path=str(gitlab.get("fixture_group", "schemasieve-fixture")),
            issue_iid=int(ids.get("issue_iid", 1)),
            merge_request_iid=int(ids.get("merge_request_iid", 1)),
            snippet_id=int(ids.get("snippet_id", 1)),
            pipeline_id=int(ids.get("pipeline_id", 1)),
            variable_key=str(ids.get("variable_key", "SCHEMASIEVE_VAR")),
            project_global_id=project_global_id,
            marker=marker,
            arg_overrides=overrides,
        )

    @property
    def project_gid_b64(self) -> str:
        """Base64 form of the fixture project global ID."""
        return encode_global_id(self.project_global_id)

    def arg_value(self, arg_name: str, field_name: str = "") -> Any:
        """Resolve one argument name to its fixture value.

        Inputs: GraphQL argument name and the field being rendered (used to
        pick the MR IID for merge-request iid arguments).
        Output: int/str value, or None when the argument has no fixture value.
        Failure modes: none.
        """
        if arg_name in self.arg_overrides:
            return self.arg_overrides[arg_name]
        if arg_name == "fullPath":
            return self.project_path
        if arg_name == "groupPath":
            return self.group_path
        if arg_name == "iid":
            lowered = field_name.lower()
            if "merge_request" in lowered or "mergerequest" in lowered or lowered == "mr":
                return self.merge_request_iid
            return self.issue_iid
        if arg_name == "first":
            return 1
        if arg_name == "id":
            return self.project_gid_b64
        return None

    def argument_map(self, field_name: str = "") -> dict[str, Any]:
        """Full fixture argument map for diagnostics and query generation.

        Output: dict covering fullPath, groupPath, iid, first and id.
        Failure modes: none.
        """
        return {
            **self.arg_overrides,
            "fullPath": self.arg_value("fullPath", field_name),
            "groupPath": self.arg_value("groupPath", field_name),
            "iid": self.arg_value("iid", field_name),
            "first": self.arg_value("first", field_name),
            "id": self.arg_value("id", field_name),
        }


def load_allowlist(path: str | Path, required: bool = False) -> set[str]:
    """Load the mutation allowlist.

    Accepts a YAML list of mutation names, or a mapping with ``allowed`` or
    ``mutations`` list. Empty file means an empty allowlist.
    Inputs: path and whether a missing file is an error.
    Output: set of allowed mutation root field names.
    Failure modes: ConfigError on invalid structure or missing required file.
    """
    allow_path = Path(path)
    if not allow_path.exists():
        if required:
            raise ConfigError(f"mutation allowlist not found: {allow_path}")
        return set()
    try:
        data = yaml.safe_load(allow_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read mutation allowlist {allow_path}: {exc}") from exc
    if data is None:
        return set()
    if isinstance(data, list):
        values = data
    elif isinstance(data, dict):
        raw = data.get("allowed", data.get("mutations", []))
        if raw is None:
            raw = []
        if not isinstance(raw, list):
            raise ConfigError(f"allowlist {allow_path} field 'allowed' must be a list")
        values = raw
    else:
        raise ConfigError(f"allowlist {allow_path} must be a list or mapping")
    return {str(v) for v in values}
