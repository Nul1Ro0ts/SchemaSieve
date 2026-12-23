"""argparse entrypoint for SchemaSieve (seven commands).

Commands: init, ingest, generate, run, diff, report, status.
CLI prints one-line summaries; modules log structured lines via logging.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from . import db as dbmod
from .diff import DiffError, diff_results, load_expected_matrix
from .fixtures import (
    ROLES,
    ConfigError,
    FixtureError,
    FixtureMap,
    config_hash,
    load_allowlist,
    load_config,
    load_tokens,
    redact,
)
from .models import QuerySpec
from .querygen import QueryGenError, dedupe_queries, generate_queries
from .report import write_reports
from .runner import DEFAULT_CONCURRENCY, RunnerError, run_matrix
from .schema import SchemaError, ingest_schema, load_schema

DEFAULT_ALLOWLIST = "mutation_allowlist.yaml"
DEFAULT_EXPECTED = "expected_matrix.yaml"


class CliError(Exception):
    """Actionable CLI-level failure (missing file, bad invocation state)."""


class RedactingFormatter(logging.Formatter):
    """Formatter that strips token patterns from every log line."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def _setup_logging(verbose: bool) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        RedactingFormatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.INFO if verbose else logging.WARNING)


def _state_dir(args: argparse.Namespace) -> Path:
    return Path(args.state_dir)


def _db_path(args: argparse.Namespace) -> Path:
    return _state_dir(args) / "schemasieve.db"


def _queries_path(args: argparse.Namespace) -> Path:
    return _state_dir(args) / "queries.json"


def _open_db(args: argparse.Namespace) -> sqlite3.Connection:
    conn = dbmod.connect(_db_path(args))
    dbmod.init_db(conn)
    return conn


def _load_query_specs(path: Path) -> list[QuerySpec]:
    if not path.exists():
        raise CliError(f"queries file not found: {path}; run 'schemasieve generate' first")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CliError(f"cannot read {path}: {exc}") from exc
    if not isinstance(raw, list):
        raise CliError(f"{path} must contain a JSON list of query specs")
    return [QuerySpec.from_dict(item) for item in raw if isinstance(item, dict)]


def _query_map_from_state(
    args: argparse.Namespace, conn: sqlite3.Connection, run_id: int
) -> dict[str, QuerySpec]:
    path = _queries_path(args)
    if path.exists():
        try:
            specs = _load_query_specs(path)
        except CliError:
            specs = []
        if specs:
            return {spec.field: spec for spec in specs}
    fallback: dict[str, QuerySpec] = {}
    for row in dbmod.load_fields(conn, run_id):
        fallback[row["field_name"]] = QuerySpec(
            field=row["field_name"],
            query=row["query_text"] or "",
            skipped_reason=row["skipped_reason"],
            depth=0,
        )
    return fallback


def _resolve_run(conn: sqlite3.Connection, run_id: int | None) -> dbmod.RunRecord:
    if run_id is not None:
        run = dbmod.get_run(conn, run_id)
        if run is None:
            raise CliError(f"run {run_id} not found")
        return run
    run = dbmod.latest_run(conn)
    if run is None:
        raise CliError("no runs yet; execute 'schemasieve run' first")
    return run


def cmd_init(args: argparse.Namespace) -> int:
    """Create state directories, validate config/tokens, initialize SQLite."""
    config = load_config(args.config)
    tokens = load_tokens()
    state = _state_dir(args)
    state.mkdir(parents=True, exist_ok=True)
    (state / "responses").mkdir(parents=True, exist_ok=True)
    Path(args.reports_dir).mkdir(parents=True, exist_ok=True)
    conn = _open_db(args)
    conn.close()
    expected_path = Path(getattr(args, "expected", None) or DEFAULT_EXPECTED)
    load_expected_matrix(expected_path)
    allow_path = Path(getattr(args, "allowlist", None) or DEFAULT_ALLOWLIST)
    load_allowlist(allow_path, required=True)
    present = sum(1 for v in tokens.values() if v)
    print(
        f"init: state ready at {state}, tokens ok for {present} roles, "
        f"config {args.config} valid, expected matrix {expected_path} valid"
    )
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    """Fetch/parse the schema (idempotent) and print type counts."""
    config = load_config(args.config)
    gitlab = config["gitlab"]
    state = _state_dir(args)
    state.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("SCHEMASIEVE_TOKEN_OWNER", "") or ""
    model, fetched = ingest_schema(
        state,
        token=token,
        endpoint=str(gitlab["endpoint"]),
        timeout_s=float(gitlab.get("request_timeout_s", 30)),
        force=bool(args.force),
    )
    print(
        f"ingest: {len(model.types)} types, "
        f"{len(model.root_fields('query'))} query fields, "
        f"{len(model.root_fields('mutation'))} mutation fields, "
        f"{'fetched' if fetched else 'cached'} source={model.source}"
    )
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    """Generate query specs for every root field and write state/queries.json."""
    config = load_config(args.config)
    state = _state_dir(args)
    schema = load_schema(state)
    fixtures = FixtureMap.from_config(config)
    qcfg = config["querygen"]
    depth = int(args.depth) if args.depth is not None else int(qcfg.get("depth", 2))
    allow_path = Path(args.allowlist or DEFAULT_ALLOWLIST)
    allowlist = load_allowlist(allow_path, required=bool(args.include_mutations))
    specs = generate_queries(
        schema,
        fixtures,
        depth=depth,
        max_root_fields=int(qcfg.get("max_root_fields", 0)),
        max_nested_fields=int(qcfg.get("max_nested_fields", 8)),
        include_mutations=bool(args.include_mutations),
        allowlist=allowlist,
    )
    specs = dedupe_queries(specs)
    state.mkdir(parents=True, exist_ok=True)
    out = _queries_path(args)
    out.write_text(
        json.dumps([s.to_dict() for s in specs], ensure_ascii=False, indent=1),
        encoding="utf-8",
    )
    runnable = sum(1 for s in specs if s.runnable)
    skipped = len(specs) - runnable
    skipped_mutations = sum(
        1 for s in specs if s.is_mutation and not s.runnable
    )
    print(
        f"generate: {runnable} queries, {skipped} skipped "
        f"({skipped_mutations} mutations), depth {depth} -> {out}"
    )
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    """Execute the query matrix under every selected role, resumable."""
    config = load_config(args.config)
    tokens = load_tokens()
    state = _state_dir(args)
    schema = load_schema(state)
    specs = _load_query_specs(_queries_path(args))
    cfg_hash = config_hash(config)
    conn = _open_db(args)
    run = dbmod.find_unfinished_run(conn, schema.schema_hash, cfg_hash)
    if run is None:
        run_id = dbmod.create_run(conn, schema.schema_hash, cfg_hash)
    else:
        run_id = run.id
    dbmod.ensure_fields(conn, run_id, specs)

    if args.role:
        if args.role not in ROLES:
            raise RunnerError(f"unknown role: {args.role}")
        roles = [args.role]
    else:
        roles = list(ROLES)
    gitlab = config["gitlab"]
    fixtures = FixtureMap.from_config(config)
    marker_needles = tuple(
        dict.fromkeys(
            n
            for n in (
                fixtures.marker,
                fixtures.project_path,
                fixtures.group_path,
                fixtures.variable_key,
            )
            if n
        )
    )
    allow_path = Path(args.allowlist or DEFAULT_ALLOWLIST)
    allowlist = load_allowlist(allow_path, required=bool(args.include_mutations))
    concurrency = (
        int(args.concurrency) if args.concurrency is not None else DEFAULT_CONCURRENCY
    )
    existing = set() if args.force else dbmod.existing_result_keys(conn, run_id)

    def on_result(result: Any) -> None:
        result.run_id = run_id
        body = result.response_body or ""
        dbmod.write_result_body(
            state, run_id, result.field_name, result.role, body
        )
        dbmod.save_result(conn, result)

    results = run_matrix(
        specs,
        roles,
        tokens,
        endpoint=str(gitlab["endpoint"]),
        timeout_s=float(gitlab.get("request_timeout_s", 30)),
        concurrency=concurrency,
        min_interval_ms=int(gitlab.get("min_interval_ms", 150)),
        markers=marker_needles,
        existing_keys=existing,
        force=bool(args.force),
        include_mutations=bool(args.include_mutations),
        allowlist=allowlist,
        on_result=on_result,
    )
    dbmod.finish_run(conn, run_id)
    conn.close()
    planned_keys = [
        (s.field, role)
        for s in specs
        if s.runnable
        and (not s.is_mutation or (args.include_mutations and s.field in allowlist))
        for role in roles
    ]
    resumed = 0 if args.force else sum(1 for key in planned_keys if key in existing)
    print(
        f"run: id {run_id}, executed {len(results)} results, "
        f"resumed-skipped {resumed}, roles {','.join(roles)}"
    )
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    """Diff actual results against expected_matrix.yaml and store flags."""
    config = load_config(args.config)
    state = _state_dir(args)
    conn = _open_db(args)
    run = _resolve_run(conn, getattr(args, "run_id", None))
    results = dbmod.load_results(conn, run.id)
    for result in results:
        result.response_body = dbmod.read_result_body(
            state, run.id, result.field_name, result.role
        )
    queries = _query_map_from_state(args, conn, run.id)
    expected_path = Path(
        getattr(args, "expected", None)
        or config.get("expected_matrix_path")
        or DEFAULT_EXPECTED
    )
    expected = load_expected_matrix(expected_path)
    fixtures = FixtureMap.from_config(config)
    enabled = config.get("enabled_feature_flags", []) or []
    flags = diff_results(
        results,
        expected,
        run_id=run.id,
        marker=fixtures.marker,
        queries_by_field=queries,
        enabled_feature_flags=enabled,
    )
    dbmod.save_flags(conn, run.id, flags)
    conn.close()
    by_class: dict[str, int] = {}
    for flag in flags:
        by_class[flag.flag_class] = by_class.get(flag.flag_class, 0) + 1
    class_text = ",".join(f"{k}={v}" for k, v in sorted(by_class.items())) or "none"
    confirmed = sum(1 for f in flags if f.confidence == "confirmed")
    print(
        f"diff: run {run.id}, {len(results)} results, {len(flags)} flags "
        f"({class_text}; confirmed={confirmed})"
    )
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Render one HackerOne-style draft per flag into reports/."""
    config = load_config(args.config)
    conn = _open_db(args)
    run = _resolve_run(conn, getattr(args, "run_id", None))
    flags = dbmod.load_flags(conn, run.id)
    conn.close()
    gitlab = config["gitlab"]
    paths = write_reports(
        flags,
        args.reports_dir,
        endpoint=str(gitlab["endpoint"]),
        fixture_project=str(gitlab.get("fixture_project", "")),
        fixture_group=str(gitlab.get("fixture_group", "")),
    )
    print(f"report: {len(paths)} drafts -> {args.reports_dir}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    """Print one-line run summary: queries, results, flags by class."""
    load_config(args.config)
    conn = _open_db(args)
    run = dbmod.latest_run(conn)
    if run is None:
        print("status: no runs yet")
        conn.close()
        return 0
    summary = dbmod.status_summary(conn, run.id)
    total_flags = sum(summary["flags_by_class"].values())
    class_text = (
        ",".join(
            f"{k}={v}" for k, v in sorted(summary["flags_by_class"].items())
        )
        or "none"
    )
    print(
        f"status: run {run.id} queries={summary['queries']} "
        f"skipped={summary['skipped']} results={summary['results']} "
        f"flags={total_flags} by_class={class_text} "
        f"confirmed={summary['confirmed']} "
        f"finished={run.finished_at or 'no'}"
    )
    conn.close()
    return 0


def _add_common(parser: argparse.ArgumentParser, suppress_defaults: bool = False) -> None:
    def default_for(value: Any) -> Any:
        return argparse.SUPPRESS if suppress_defaults else value

    parser.add_argument(
        "--config",
        default=default_for("config.yaml"),
        help="path to config.yaml (default: config.yaml)",
    )
    parser.add_argument(
        "--state-dir",
        default=default_for("state"),
        help="state directory (default: state)",
    )
    parser.add_argument(
        "--reports-dir",
        default=default_for("reports"),
        help="report output dir (default: reports)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        default=default_for(False),
        help="per-request logging with token redaction",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the argparse parser with all seven subcommands.

    Options may be given before or after the subcommand; subparser defaults
    are suppressed so a pre-subcommand value is never overwritten.
    Output: ArgumentParser. Failure modes: none.
    """
    parser = argparse.ArgumentParser(
        prog="schemasieve",
        description=(
            "SchemaSieve — GitLab GraphQL field-level authorization leak scanner "
            "(read-only; mutations opt-in + allowlisted)."
        ),
    )
    _add_common(parser)
    parser.add_argument("--version", action="version", version=f"schemasieve {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    _add_common(common, suppress_defaults=True)

    p_init = sub.add_parser("init", parents=[common], help="create state dirs, validate config + tokens")
    p_init.add_argument("--expected", default=None, help="expected matrix path")
    p_init.add_argument("--allowlist", default=None, help="mutation allowlist path")
    p_init.set_defaults(func=cmd_init)

    p_ingest = sub.add_parser("ingest", parents=[common], help="fetch + parse the GitLab schema")
    p_ingest.add_argument("--force", action="store_true", help="ignore cached schema")
    p_ingest.set_defaults(func=cmd_ingest)

    p_gen = sub.add_parser("generate", parents=[common], help="generate queries for root fields")
    p_gen.add_argument("--depth", type=int, default=None, help="selection depth (default config: 2)")
    p_gen.add_argument("--include-mutations", action="store_true", help="generate allowlisted mutations")
    p_gen.add_argument("--allowlist", default=None, help="mutation allowlist path")
    p_gen.set_defaults(func=cmd_generate)

    p_run = sub.add_parser("run", parents=[common], help="execute the query x role matrix")
    p_run.add_argument("--concurrency", type=int, default=None, help="worker count (default 3, max 8)")
    p_run.add_argument("--force", action="store_true", help="re-execute stored result rows")
    p_run.add_argument("--role", choices=ROLES, default=None, help="restrict run to one role")
    p_run.add_argument("--include-mutations", action="store_true", help="execute allowlisted mutations only")
    p_run.add_argument("--allowlist", default=None, help="mutation allowlist path")
    p_run.set_defaults(func=cmd_run)

    p_diff = sub.add_parser("diff", parents=[common], help="compare matrix and write flags")
    p_diff.add_argument("--expected", default=None, help="expected matrix path")
    p_diff.add_argument("--run-id", type=int, default=None, help="run id (default latest)")
    p_diff.set_defaults(func=cmd_diff)

    p_report = sub.add_parser("report", parents=[common], help="render HackerOne drafts")
    p_report.add_argument("--run-id", type=int, default=None, help="run id (default latest)")
    p_report.set_defaults(func=cmd_report)

    p_status = sub.add_parser("status", parents=[common], help="run summary")
    p_status.set_defaults(func=cmd_status)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint; catches every boundary error and prints one line.

    Inputs: optional argv (defaults to sys.argv[1:]).
    Output: process exit code (0 ok, 1 actionable error, 130 interrupted).
    Failure modes: none leaked as traceback; all exceptions become one line.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(bool(getattr(args, "verbose", False)))
    try:
        return int(args.func(args))
    except (
        CliError,
        ConfigError,
        FixtureError,
        SchemaError,
        QueryGenError,
        RunnerError,
        DiffError,
        sqlite3.Error,
        OSError,
        ValueError,
        KeyError,
    ) as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
