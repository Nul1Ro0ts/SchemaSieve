"""HackerOne-style markdown drafts, one per flag, always marked DRAFT.

Nothing here submits to HackerOne. Tokens are redacted from every emitted byte.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .fixtures import redact
from .models import Flag

DRAFT_BANNER = "DRAFT — VERIFY BEFORE SUBMISSION"

_IMPACT_BY_CLASS: dict[str, str] = {
    "AUTHZ_LEAK": (
        "A role below the documented minimum receives non-null object data. "
        "Any field returned here is readable without the required membership "
        "role, breaking GitLab's documented permission boundary."
    ),
    "NESTED_LEAK": (
        "The root field is authorized for this role, but nested connection "
        "nodes contain objects from a scope the role is not allowed to read. "
        "The leak is reachable from an otherwise legitimate query."
    ),
    "EXISTENCE_ORACLE": (
        "The status/error differential between roles reveals whether a private "
        "object exists, enabling enumeration of private projects, issues or "
        "other resources."
    ),
    "ERROR_DATA_LEAK": (
        "An error message reflects restricted object fields, exposing data "
        "that should never appear in a GraphQL error payload."
    ),
    "FLAG_OFF_LEAK": (
        "A field documented as feature-flag-gated returns data while the flag "
        "is off, exposing unreleased or disabled functionality to the role."
    ),
    "IDOR_CANDIDATE": (
        "The resolver accepts a client-supplied global ID and returns an object "
        "across a permission boundary, suggesting an object-level authorization "
        "gap (IDOR) in the resolver."
    ),
}

_REMEDIATION_BY_CLASS: dict[str, str] = {
    "AUTHZ_LEAK": (
        "Enforce the documented ability check at the field/resolver level for "
        "every role, and add a regression spec covering the unauthorized role."
    ),
    "NESTED_LEAK": (
        "Apply the same authorization scope to connection resolvers and node "
        "types so restricted objects are filtered from nested nodes."
    ),
    "EXISTENCE_ORACLE": (
        "Return a uniform not-found response for unauthorized and missing "
        "objects, avoiding status/error differentials between roles."
    ),
    "ERROR_DATA_LEAK": (
        "Return generic error messages that never include field values or "
        "object attributes, and log details server-side only."
    ),
    "FLAG_OFF_LEAK": (
        "Gate the field output on the feature flag check in addition to schema "
        "visibility, and return null/unauthorized when the flag is disabled."
    ),
    "IDOR_CANDIDATE": (
        "Authorize the resolved object against the current user after decoding "
        "the global ID; never rely on the client-supplied ID alone."
    ),
}

_SAFE = re.compile(r"[^A-Za-z0-9_.-]+")


def _sanitize(value: str) -> str:
    cleaned = _SAFE.sub("_", value).strip("._")
    return cleaned or "x"


def _short_hash(flag: Flag) -> str:
    sha = str(flag.evidence.get("response_sha256") or "")
    if len(sha) >= 8:
        return sha[:8]
    seed = f"{flag.run_id}:{flag.field_name}:{flag.role}:{flag.flag_class}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]


def report_filename(flag: Flag) -> str:
    """Build ``<severity>_<field>_<role>_<short-hash>.md`` for a flag.

    Inputs: Flag with evidence. Output: safe filename string.
    Failure modes: none.
    """
    return (
        f"{_sanitize(flag.severity.lower())}_{_sanitize(flag.field_name)}_"
        f"{_sanitize(flag.role.lower())}_{_short_hash(flag)}.md"
    )


def _curl_request(endpoint: str, role: str, query: str) -> str:
    payload = json.dumps({"query": query}, ensure_ascii=False)
    payload_shell = payload.replace("'", "'\"'\"'")
    lines = [
        f"curl -sS -X POST '{endpoint}' \\",
        "  -H 'Content-Type: application/json' \\",
    ]
    if role != "anonymous":
        token_var = f"SCHEMASIEVE_TOKEN_{role.upper()}"
        lines.append(
            f"  -H 'Authorization: Bearer <REDACTED:{token_var}>' \\"
        )
    lines.append(f"  --data-binary '{payload_shell}'")
    return "\n".join(lines)


def render_report(
    flag: Flag,
    endpoint: str = "https://gitlab.com/api/graphql",
    fixture_project: str = "",
    fixture_group: str = "",
) -> str:
    """Render one flag as a HackerOne-style markdown draft.

    Inputs: Flag (evidence populated), target endpoint/fixture names.
    Output: markdown text with tokens redacted and DRAFT banner included.
    Failure modes: never raises for missing optional evidence fields.
    """
    evidence: dict[str, Any] = flag.evidence or {}
    query = str(evidence.get("query") or "(query text unavailable)")
    expected_role = str(evidence.get("expected_role") or "unknown")
    group = str(evidence.get("group") or "")
    obj = group if group and group not in {"override", "unmapped"} else flag.field_name
    title = f"GraphQL {flag.field_name} leaks {obj} to {flag.role}"
    impact = _IMPACT_BY_CLASS.get(flag.flag_class, "Authorization boundary violation.")
    remediation = _REMEDIATION_BY_CLASS.get(
        flag.flag_class, "Enforce authorization at the resolver boundary."
    )
    excerpt = str(evidence.get("response_excerpt") or "")
    errors = evidence.get("errors") or []
    if flag.role == "anonymous":
        auth_step = "Send the query without authentication (anonymous; no Authorization header)."
    else:
        auth_step = (
            f"Authenticate as the `{flag.role}` account with a personal access "
            "token carrying the `read_api` scope."
        )
    lines: list[str] = [
        f"> **{DRAFT_BANNER}**",
        "",
        f"# {title}",
        "",
        "## Summary",
        "",
        f"- **Flag class:** `{flag.flag_class}`",
        f"- **Severity:** `{flag.severity}`",
        f"- **Confidence:** `{flag.confidence}` (confirmed requires the fixture-unique marker in the response)",
        f"- **Field:** `{flag.field_name}`",
        f"- **Role tested:** `{flag.role}`",
        f"- **Expected minimum role:** `{expected_role}`",
        "",
        "## Environment",
        "",
        f"- Target: GitLab.com GraphQL API — `{endpoint}`",
        f"- Fixture project: `{fixture_project or '(see config.yaml)'}`",
        f"- Fixture group: `{fixture_group or '(see config.yaml)'}`",
        f"- Run ID: `{flag.run_id}`",
        "",
        "## Steps to Reproduce",
        "",
        f"1. {auth_step}",
        "2. Execute the exact GraphQL query:",
        "",
        "```graphql",
        query,
        "```",
        "",
        "3. Replay with curl (token redacted):",
        "",
        "```bash",
        _curl_request(endpoint, flag.role, query),
        "```",
        "",
        "## Expected Behavior",
        "",
        (
            f"With documented minimum role `{expected_role}`, the `{flag.role}` "
            "role must not receive the object/data below (null data or an "
            "authorization error consistent with missing objects)."
        ),
        "",
        "## Actual Behavior",
        "",
        (
            f"HTTP status `{evidence.get('http_status', 'n/a')}`; data present: "
            f"`{bool(evidence.get('data_present', False))}`; "
            f"fixture marker found: `{bool(evidence.get('fixture_marker_found', False))}`."
        ),
        "",
        "```json",
        excerpt or "(response body not captured)",
        "```",
        "",
        "Errors:",
        "",
        "```json",
        json.dumps(errors, ensure_ascii=False, indent=2),
        "```",
        "",
        "## Impact",
        "",
        impact,
        "",
        "## Suggested Remediation",
        "",
        remediation,
        "",
        "## Attachments",
        "",
        f"- Response SHA-256: `{evidence.get('response_sha256', 'n/a')}`",
        f"- Run ID: `{flag.run_id}`",
        f"- Flag rank: `{flag.rank}`",
        "",
    ]
    return redact("\n".join(lines))


def write_reports(
    flags: list[Flag],
    reports_dir: str | Path,
    endpoint: str = "https://gitlab.com/api/graphql",
    fixture_project: str = "",
    fixture_group: str = "",
) -> list[Path]:
    """Write one markdown draft per flag into ``reports_dir``.

    Inputs: flags (already ranked), output directory, endpoint/fixture names.
    Output: written paths in rank order.
    Failure modes: OSError when the output directory is not writable.
    """
    out = Path(reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for flag in sorted(flags, key=lambda f: f.rank):
        path = out / report_filename(flag)
        content = render_report(
            flag,
            endpoint=endpoint,
            fixture_project=fixture_project,
            fixture_group=fixture_group,
        )
        path.write_text(redact(content), encoding="utf-8")
        paths.append(path)
    return paths
