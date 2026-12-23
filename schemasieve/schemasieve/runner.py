"""Execution matrix: QuerySpec x role with retry, backoff and rate floor.

Every network call has an explicit timeout. 429/5xx retry up to 4 attempts with
``2**attempt + uniform(0, 0.5)`` seconds sleep. Each worker thread keeps a
fixed inter-request floor (never below 150 ms), and concurrency is capped.
"""

from __future__ import annotations

import hashlib
import json
import logging
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Iterable, Sequence

import httpx

from .fixtures import ROLES, redact
from .models import QuerySpec, Result

LOG = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 30.0
DEFAULT_CONCURRENCY = 3
MAX_CONCURRENCY = 8
MIN_INTERVAL_FLOOR_MS = 150
MAX_ATTEMPTS = 4


class RunnerError(Exception):
    """Raised only for invalid runner configuration, never for request faults."""


def _canonical_sha256(payload: Any, raw_text: str) -> str:
    """Hash canonicalized JSON when parseable, otherwise raw UTF-8 text."""
    if payload is not None:
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()


def _has_marker(text: str, markers: Sequence[str]) -> bool:
    return any(m and m in text for m in markers)


def _error_messages(payload: Any) -> list[str]:
    if not isinstance(payload, dict):
        return []
    raw_errors = payload.get("errors")
    if not isinstance(raw_errors, list):
        return []
    out: list[str] = []
    for item in raw_errors:
        if isinstance(item, dict):
            msg = item.get("message", item)
        else:
            msg = item
        out.append(redact(str(msg)))
    return out


def _backoff_seconds(attempt: int) -> float:
    return (2**attempt) + random.uniform(0, 0.5)


def execute_query(
    spec: QuerySpec,
    role: str,
    token: str | None,
    endpoint: str,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    markers: Sequence[str] = (),
    max_attempts: int = MAX_ATTEMPTS,
) -> Result:
    """POST one GraphQL query under one role and return a Result.

    Inputs: QuerySpec (runnable), role name, token (None for anonymous),
    endpoint, explicit timeout, fixture marker needles, retry attempt cap.
    Output: Result with status, data presence, marker presence, error messages,
    elapsed ms, canonical response SHA-256 and raw body (redacted on disk).
    Failure modes: never raises for HTTP/network/JSON faults; those become
    Result rows (RATE_LIMITED, HTTP_<status>_AFTER_RETRIES, MALFORMED_JSON,
    NETWORK_ERROR). Raises RunnerError only for an unknown role or empty query.
    """
    if role not in ROLES:
        raise RunnerError(f"unknown role: {role}")
    if not spec.runnable:
        raise RunnerError(f"query for {spec.field} is not runnable")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload_json = {"query": spec.query}

    started = time.perf_counter()
    resp: httpx.Response | None = None
    retry_errors: list[str] = []
    last_network_error: str | None = None

    for attempt in range(max_attempts):
        try:
            resp = httpx.post(
                endpoint,
                json=payload_json,
                headers=headers,
                timeout=timeout_s,
            )
        except httpx.HTTPError as exc:
            last_network_error = redact(str(exc))
            resp = None
            if attempt < max_attempts - 1:
                delay = _backoff_seconds(attempt)
                LOG.warning(
                    "network error field=%s role=%s attempt=%d retry_in=%.2fs err=%s",
                    spec.field,
                    role,
                    attempt + 1,
                    delay,
                    last_network_error,
                )
                time.sleep(delay)
                continue
            break

        status = resp.status_code
        if (status == 429 or 500 <= status < 600) and attempt < max_attempts - 1:
            delay = _backoff_seconds(attempt)
            retry_errors.append(f"HTTP_{status}")
            LOG.warning(
                "retryable status field=%s role=%s attempt=%d status=%d retry_in=%.2fs",
                spec.field,
                role,
                attempt + 1,
                status,
                delay,
            )
            time.sleep(delay)
            continue
        break

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

    if resp is None:
        return Result(
            field_name=spec.field,
            role=role,
            http_status=0,
            data_present=False,
            fixture_marker_found=False,
            errors=[f"NETWORK_ERROR: {last_network_error or 'request failed'}"],
            elapsed_ms=elapsed_ms,
            response_sha256=_canonical_sha256(None, ""),
            response_body="",
        )

    raw_text = resp.text or ""
    status = resp.status_code
    body_json: Any = None
    malformed = False
    try:
        body_json = resp.json()
    except ValueError:
        malformed = True

    if status == 429:
        return Result(
            field_name=spec.field,
            role=role,
            http_status=status,
            data_present=False,
            fixture_marker_found=_has_marker(raw_text, markers),
            errors=["RATE_LIMITED"],
            elapsed_ms=elapsed_ms,
            response_sha256=_canonical_sha256(body_json, raw_text),
            response_body=raw_text,
        )
    if status >= 500:
        return Result(
            field_name=spec.field,
            role=role,
            http_status=status,
            data_present=False,
            fixture_marker_found=_has_marker(raw_text, markers),
            errors=[f"HTTP_{status}_AFTER_RETRIES"],
            elapsed_ms=elapsed_ms,
            response_sha256=_canonical_sha256(body_json, raw_text),
            response_body=raw_text,
        )

    if malformed:
        errors = (
            [f"MALFORMED_JSON: {redact(str(body_json if body_json else 'invalid response body'))}"]
            if status == 200
            else [f"HTTP_{status}"]
        )
        return Result(
            field_name=spec.field,
            role=role,
            http_status=status,
            data_present=False,
            fixture_marker_found=_has_marker(raw_text, markers),
            errors=errors,
            elapsed_ms=elapsed_ms,
            response_sha256=_canonical_sha256(None, raw_text),
            response_body=raw_text,
        )

    errors = _error_messages(body_json)
    data_present = False
    if isinstance(body_json, dict):
        data = body_json.get("data")
        if isinstance(data, dict) and data.get(spec.field) is not None:
            data_present = True

    if status != 200 and not errors:
        errors = [f"HTTP_{status}"]

    return Result(
        field_name=spec.field,
        role=role,
        http_status=status,
        data_present=data_present,
        fixture_marker_found=_has_marker(raw_text, markers),
        errors=errors,
        elapsed_ms=elapsed_ms,
        response_sha256=_canonical_sha256(body_json, raw_text),
        response_body=raw_text,
    )


def _marker_needles(marker: str, extra: Sequence[str]) -> tuple[str, ...]:
    needles = [m for m in (marker,) if m]
    needles.extend(e for e in extra if e)
    return tuple(dict.fromkeys(needles))


def _run_task(
    spec: QuerySpec,
    role: str,
    token: str | None,
    endpoint: str,
    timeout_s: float,
    markers: Sequence[str],
    interval_s: float,
    tls: threading.local,
) -> Result:
    """Run one task on a worker thread, enforcing that thread's floor."""
    last_done: float | None = getattr(tls, "last_done", None)
    if last_done is not None:
        wait = interval_s - (time.monotonic() - last_done)
        if wait > 0:
            time.sleep(wait)
    try:
        result = execute_query(
            spec,
            role,
            token,
            endpoint,
            timeout_s=timeout_s,
            markers=markers,
        )
    except Exception as exc:
        result = Result(
            field_name=spec.field,
            role=role,
            http_status=0,
            data_present=False,
            fixture_marker_found=False,
            errors=[f"INTERNAL_ERROR: {redact(str(exc))}"],
            elapsed_ms=0.0,
            response_sha256=_canonical_sha256(None, ""),
            response_body="",
        )
    finally:
        tls.last_done = time.monotonic()
    LOG.info(
        "field=%s role=%s status=%d data=%s marker=%s elapsed_ms=%.1f errors=%s",
        result.field_name,
        result.role,
        result.http_status,
        result.data_present,
        result.fixture_marker_found,
        result.elapsed_ms,
        redact(" | ".join(result.errors)) if result.errors else "-",
    )
    return result


def run_matrix(
    specs: Iterable[QuerySpec],
    roles: Sequence[str],
    tokens: dict[str, str | None],
    endpoint: str,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    concurrency: int = DEFAULT_CONCURRENCY,
    min_interval_ms: int = MIN_INTERVAL_FLOOR_MS,
    markers: Sequence[str] = (),
    existing_keys: set[tuple[str, str]] | None = None,
    force: bool = False,
    include_mutations: bool = False,
    allowlist: set[str] | None = None,
    on_result: Callable[[Result], None] | None = None,
) -> list[Result]:
    """Execute every runnable QuerySpec under every requested role.

    Inputs: specs, role list, tokens mapping, endpoint, explicit timeout,
    concurrency (clamped to 1..MAX_CONCURRENCY), min_interval_ms (floor 150),
    fixture marker needles, already-stored result keys for resume, force flag,
    mutation opt-in + allowlist, optional per-result callback (called on the
    main thread as each task completes).
    Output: list of Result in deterministic task order.
    Failure modes: RunnerError for unknown roles or duplicate/empty task plan;
    request faults are recorded as Result rows, never raised.
    """
    for role in roles:
        if role not in ROLES:
            raise RunnerError(f"unknown role: {role}")
    workers = max(1, min(int(concurrency), MAX_CONCURRENCY))
    if int(concurrency) != workers:
        LOG.warning("concurrency clamped to %d", workers)
    floor_ms = max(int(min_interval_ms), MIN_INTERVAL_FLOOR_MS)
    if int(min_interval_ms) < floor_ms:
        LOG.warning("min_interval_ms raised to safe floor %d", floor_ms)
    existing = set(existing_keys or ())
    allowed = set(allowlist or ())

    tasks: list[tuple[QuerySpec, str, str | None]] = []
    for spec in specs:
        if not spec.runnable:
            continue
        if spec.is_mutation and not (include_mutations and spec.field in allowed):
            LOG.warning("refusing mutation query not allowed: %s", spec.field)
            continue
        for role in roles:
            if not force and (spec.field, role) in existing:
                continue
            tasks.append((spec, role, tokens.get(role)))

    if not tasks:
        return []

    tls = threading.local()
    interval_s = floor_ms / 1000.0
    results_by_index: dict[tuple[str, str], Result] = {}
    with ThreadPoolExecutor(max_workers=min(workers, len(tasks))) as pool:
        future_map = {
            pool.submit(
                _run_task,
                spec,
                role,
                token,
                endpoint,
                timeout_s,
                markers,
                interval_s,
                tls,
            ): (spec.field, role)
            for spec, role, token in tasks
        }
        for fut in as_completed(future_map):
            key = future_map[fut]
            try:
                result = fut.result()
            except Exception as exc:
                result = Result(
                    field_name=key[0],
                    role=key[1],
                    http_status=0,
                    data_present=False,
                    fixture_marker_found=False,
                    errors=[f"INTERNAL_ERROR: {redact(str(exc))}"],
                    elapsed_ms=0.0,
                    response_sha256=_canonical_sha256(None, ""),
                    response_body="",
                )
            results_by_index[key] = result
            if on_result is not None:
                on_result(result)

    ordered: list[Result] = []
    for spec, role, _token in tasks:
        result = results_by_index.get((spec.field, role))
        if result is not None:
            ordered.append(result)
    return ordered
