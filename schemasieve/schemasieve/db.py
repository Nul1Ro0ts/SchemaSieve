"""SQLite state store and response-body spool for SchemaSieve.

Every statement is parameterized. Tokens are redacted before any value touches
the database or the response spool.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .fixtures import redact
from .models import Flag, QuerySpec, Result, RunRecord

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    schema_hash TEXT NOT NULL,
    config_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fields (
    run_id INTEGER NOT NULL,
    field_name TEXT NOT NULL,
    query_text TEXT,
    skipped_reason TEXT
);
CREATE TABLE IF NOT EXISTS results (
    run_id INTEGER NOT NULL,
    field_name TEXT NOT NULL,
    role TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    data_present INTEGER NOT NULL,
    fixture_marker_found INTEGER NOT NULL,
    errors_json TEXT NOT NULL,
    elapsed_ms REAL NOT NULL,
    response_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS flags (
    run_id INTEGER NOT NULL,
    field_name TEXT NOT NULL,
    role TEXT NOT NULL,
    flag_class TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fields_run_field ON fields(run_id, field_name);
CREATE UNIQUE INDEX IF NOT EXISTS idx_results_run_field_role
    ON results(run_id, field_name, role);
CREATE INDEX IF NOT EXISTS idx_flags_run_field_role
    ON flags(run_id, field_name, role);
"""

_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open (creating parents) the SQLite state database.

    Inputs: path to the DB file.
    Output: sqlite3.Connection with Row factory.
    Failure modes: sqlite3.OperationalError when the directory is not writable.
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create all tables and indexes if absent.

    Inputs: open connection. Output: None.
    Failure modes: sqlite3.Error on schema failure.
    """
    conn.executescript(_SCHEMA)
    conn.commit()


def _row_to_run(row: sqlite3.Row | None) -> RunRecord | None:
    if row is None:
        return None
    return RunRecord(
        id=int(row["id"]),
        started_at=str(row["started_at"]),
        finished_at=row["finished_at"],
        schema_hash=str(row["schema_hash"]),
        config_hash=str(row["config_hash"]),
    )


def create_run(
    conn: sqlite3.Connection,
    schema_hash: str,
    config_hash: str,
    started_at: str | None = None,
) -> int:
    """Insert a new run row.

    Inputs: connection, schema/config digests, optional ISO timestamp.
    Output: integer run id.
    Failure modes: sqlite3.Error on write failure.
    """
    cur = conn.execute(
        "INSERT INTO runs(started_at, finished_at, schema_hash, config_hash) "
        "VALUES (?, NULL, ?, ?)",
        (started_at or utc_now(), schema_hash, config_hash),
    )
    conn.commit()
    return int(cur.lastrowid)


def get_run(conn: sqlite3.Connection, run_id: int) -> RunRecord | None:
    """Fetch one run by id; returns None when it does not exist."""
    row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    return _row_to_run(row)


def latest_run(conn: sqlite3.Connection) -> RunRecord | None:
    """Fetch the most recently created run; returns None when no runs exist."""
    row = conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    return _row_to_run(row)


def find_unfinished_run(
    conn: sqlite3.Connection, schema_hash: str, config_hash: str
) -> RunRecord | None:
    """Find the newest unfinished run matching the current schema/config hashes.

    Inputs: connection and digests. Output: RunRecord or None.
    Failure modes: sqlite3.Error on read failure.
    """
    row = conn.execute(
        "SELECT * FROM runs WHERE finished_at IS NULL AND schema_hash = ? "
        "AND config_hash = ? ORDER BY id DESC LIMIT 1",
        (schema_hash, config_hash),
    ).fetchone()
    return _row_to_run(row)


def finish_run(conn: sqlite3.Connection, run_id: int, finished_at: str | None = None) -> None:
    """Stamp a run as finished.

    Inputs: connection, run id, optional ISO timestamp. Output: None.
    Failure modes: sqlite3.Error on write failure.
    """
    conn.execute(
        "UPDATE runs SET finished_at = ? WHERE id = ?",
        (finished_at or utc_now(), run_id),
    )
    conn.commit()


def ensure_fields(conn: sqlite3.Connection, run_id: int, specs: Iterable[QuerySpec]) -> int:
    """Record generated query specs for a run once.

    On resume the existing field rows are kept. Returns the number of rows
    inserted (0 when rows already existed).
    Failure modes: sqlite3.Error on write failure.
    """
    existing = int(
        conn.execute(
            "SELECT COUNT(*) FROM fields WHERE run_id = ?", (run_id,)
        ).fetchone()[0]
    )
    if existing:
        return 0
    rows = [
        (
            run_id,
            spec.field,
            redact(spec.query),
            redact(spec.skipped_reason) if spec.skipped_reason else None,
        )
        for spec in specs
    ]
    conn.executemany(
        "INSERT INTO fields(run_id, field_name, query_text, skipped_reason) "
        "VALUES (?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    return len(rows)


def load_fields(conn: sqlite3.Connection, run_id: int) -> list[dict[str, Any]]:
    """Return fields rows for a run ordered by insertion.

    Output: list of dicts with field_name, query_text, skipped_reason.
    Failure modes: sqlite3.Error on read failure.
    """
    rows = conn.execute(
        "SELECT field_name, query_text, skipped_reason FROM fields WHERE run_id = ? "
        "ORDER BY rowid",
        (run_id,),
    ).fetchall()
    return [
        {
            "field_name": str(r["field_name"]),
            "query_text": r["query_text"],
            "skipped_reason": r["skipped_reason"],
        }
        for r in rows
    ]


def existing_result_keys(conn: sqlite3.Connection, run_id: int) -> set[tuple[str, str]]:
    """Return ``(field_name, role)`` pairs already stored for a run."""
    rows = conn.execute(
        "SELECT field_name, role FROM results WHERE run_id = ?", (run_id,)
    ).fetchall()
    return {(str(r["field_name"]), str(r["role"])) for r in rows}


def save_result(conn: sqlite3.Connection, result: Result) -> None:
    """Insert or replace one result row (redacted on write).

    Inputs: connection and Result with run_id set.
    Failure modes: ValueError when run_id is missing; sqlite3.Error on write.
    """
    if result.run_id is None:
        raise ValueError("Result.run_id must be set before saving")
    errors_json = redact(json.dumps(result.errors, ensure_ascii=False))
    conn.execute(
        "INSERT OR REPLACE INTO results(run_id, field_name, role, http_status, "
        "data_present, fixture_marker_found, errors_json, elapsed_ms, response_sha256) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            result.run_id,
            result.field_name,
            result.role,
            int(result.http_status),
            1 if result.data_present else 0,
            1 if result.fixture_marker_found else 0,
            errors_json,
            float(result.elapsed_ms),
            result.response_sha256,
        ),
    )
    conn.commit()


def load_results(
    conn: sqlite3.Connection, run_id: int, role: str | None = None
) -> list[Result]:
    """Load results for a run, optionally filtered to one role.

    The response body is not in SQLite; it is read separately with
    ``read_result_body``. Returns results ordered by rowid.
    Failure modes: sqlite3.Error on read failure.
    """
    if role is None:
        rows = conn.execute(
            "SELECT * FROM results WHERE run_id = ? ORDER BY rowid", (run_id,)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM results WHERE run_id = ? AND role = ? ORDER BY rowid",
            (run_id, role),
        ).fetchall()
    out: list[Result] = []
    for r in rows:
        try:
            errors = json.loads(r["errors_json"])
            if not isinstance(errors, list):
                errors = [str(errors)]
        except (TypeError, json.JSONDecodeError):
            errors = [str(r["errors_json"])]
        out.append(
            Result(
                field_name=str(r["field_name"]),
                role=str(r["role"]),
                http_status=int(r["http_status"]),
                data_present=bool(r["data_present"]),
                fixture_marker_found=bool(r["fixture_marker_found"]),
                errors=[str(e) for e in errors],
                elapsed_ms=float(r["elapsed_ms"]),
                response_sha256=str(r["response_sha256"]),
                run_id=int(r["run_id"]),
            )
        )
    return out


def save_flags(conn: sqlite3.Connection, run_id: int, flags: Iterable[Flag]) -> int:
    """Replace all flags for a run with the given list.

    Evidence JSON is serialized and redacted before write. Returns count stored.
    Failure modes: sqlite3.Error on write failure.
    """
    conn.execute("DELETE FROM flags WHERE run_id = ?", (run_id,))
    rows = []
    for flag in flags:
        evidence = redact(json.dumps(flag.evidence, ensure_ascii=False, sort_keys=True))
        rows.append(
            (
                run_id,
                flag.field_name,
                flag.role,
                flag.flag_class,
                flag.severity,
                flag.confidence,
                evidence,
            )
        )
    conn.executemany(
        "INSERT INTO flags(run_id, field_name, role, flag_class, severity, confidence, "
        "evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    return len(rows)


def load_flags(conn: sqlite3.Connection, run_id: int) -> list[Flag]:
    """Load flags for a run in stored rank order.

    Failure modes: sqlite3.Error on read failure; malformed evidence falls back
    to an empty dict rather than crashing reporting.
    """
    rows = conn.execute(
        "SELECT rowid, * FROM flags WHERE run_id = ? ORDER BY rowid", (run_id,)
    ).fetchall()
    out: list[Flag] = []
    for idx, r in enumerate(rows):
        try:
            evidence = json.loads(r["evidence_json"] or "{}")
            if not isinstance(evidence, dict):
                evidence = {"value": evidence}
        except (TypeError, json.JSONDecodeError):
            evidence = {}
        out.append(
            Flag(
                run_id=int(r["run_id"]),
                field_name=str(r["field_name"]),
                role=str(r["role"]),
                flag_class=str(r["flag_class"]),
                severity=str(r["severity"]),
                confidence=str(r["confidence"]),
                evidence=evidence,
                rank=int(evidence.get("rank", idx + 1)),
            )
        )
    return out


def status_summary(conn: sqlite3.Connection, run_id: int) -> dict[str, Any]:
    """Aggregate counts for a run: queries, results, flags by class/severity.

    Inputs: connection and run id.
    Output: dict with keys queries, skipped, results, flags_by_class,
    flags_by_severity, flags_by_confidence, confirmed.
    Failure modes: sqlite3.Error on read failure.
    """
    fields_total = int(
        conn.execute(
            "SELECT COUNT(*) FROM fields WHERE run_id = ?", (run_id,)
        ).fetchone()[0]
    )
    skipped = int(
        conn.execute(
            "SELECT COUNT(*) FROM fields WHERE run_id = ? AND skipped_reason IS NOT NULL",
            (run_id,),
        ).fetchone()[0]
    )
    results_total = int(
        conn.execute(
            "SELECT COUNT(*) FROM results WHERE run_id = ?", (run_id,)
        ).fetchone()[0]
    )
    by_class = {
        str(r["flag_class"]): int(r["n"])
        for r in conn.execute(
            "SELECT flag_class, COUNT(*) AS n FROM flags WHERE run_id = ? GROUP BY flag_class",
            (run_id,),
        ).fetchall()
    }
    by_sev = {
        str(r["severity"]): int(r["n"])
        for r in conn.execute(
            "SELECT severity, COUNT(*) AS n FROM flags WHERE run_id = ? GROUP BY severity",
            (run_id,),
        ).fetchall()
    }
    by_conf = {
        str(r["confidence"]): int(r["n"])
        for r in conn.execute(
            "SELECT confidence, COUNT(*) AS n FROM flags WHERE run_id = ? GROUP BY confidence",
            (run_id,),
        ).fetchall()
    }
    return {
        "queries": fields_total,
        "skipped": skipped,
        "results": results_total,
        "flags_by_class": by_class,
        "flags_by_severity": by_sev,
        "flags_by_confidence": by_conf,
        "confirmed": by_conf.get("confirmed", 0),
    }


def _safe_name(value: str) -> str:
    cleaned = _SAFE_NAME.sub("_", value).strip("._")
    return cleaned or "x"


def result_body_path(state_dir: str | Path, run_id: int, field_name: str, role: str) -> Path:
    """Deterministic path for a stored response body.

    Inputs: state directory, run id, field and role names.
    Output: Path under ``<state_dir>/responses/<run_id>/<role>/<field>.json``.
    Failure modes: none (pure path construction).
    """
    return (
        Path(state_dir)
        / "responses"
        / str(run_id)
        / _safe_name(role)
        / f"{_safe_name(field_name)}.json"
    )


def write_result_body(
    state_dir: str | Path, run_id: int, field_name: str, role: str, body: str
) -> str:
    """Write a redacted response body to the spool.

    Inputs: state dir, identifiers, raw response text.
    Output: the redacted text actually written.
    Failure modes: OSError when the spool is not writable.
    """
    safe_body = redact(body)
    path = result_body_path(state_dir, run_id, field_name, role)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(safe_body, encoding="utf-8")
    return safe_body


def read_result_body(
    state_dir: str | Path, run_id: int, field_name: str, role: str
) -> str | None:
    """Read a stored response body; returns None when absent.

    Failure modes: OSError on unreadable file.
    """
    path = result_body_path(state_dir, run_id, field_name, role)
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
