"""Runner tests using pytest-httpx mocks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from schemasieve import runner
from schemasieve.models import QuerySpec
from schemasieve.runner import execute_query, run_matrix

FIXTURES = Path(__file__).parent / "fixtures" / "responses"
ENDPOINT = "https://gitlab.com/api/graphql"


def load_response(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def make_spec(field: str = "serverVersion", query: str | None = None) -> QuerySpec:
    return QuerySpec(
        field=field,
        query=query or f"query {{ {field} }}",
        skipped_reason=None,
        depth=2,
    )


def test_200_with_data_and_no_auth_for_anonymous(httpx_mock):
    body = load_response("ok_data.json")
    httpx_mock.add_response(json=body)
    result = execute_query(make_spec(), "anonymous", None, ENDPOINT, markers=("MARK",))
    assert result.http_status == 200
    assert result.data_present is True
    assert result.fixture_marker_found is True
    assert result.errors == []
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert result.response_sha256 == hashlib.sha256(canonical.encode()).hexdigest()
    request = httpx_mock.get_requests()[0]
    assert "authorization" not in {k.lower() for k in request.headers}
    assert json.loads(request.content)["query"] == "query { serverVersion }"


def test_token_header_and_logs_do_not_leak_token(httpx_mock, caplog):
    httpx_mock.add_response(json=load_response("ok_data.json"))
    token = "glpat-SECRETVALUE123456"
    with caplog.at_level("INFO"):
        result = execute_query(make_spec(), "guest", token, ENDPOINT)
    assert result.http_status == 200
    request = httpx_mock.get_requests()[0]
    assert request.headers["Authorization"] == f"Bearer {token}"
    assert token not in caplog.text


def test_200_with_errors_records_messages(httpx_mock):
    body = load_response("graphql_errors.json")
    httpx_mock.add_response(json=body)
    result = execute_query(
        make_spec("project", "query { project { id } }"), "anonymous", None, ENDPOINT
    )
    assert result.http_status == 200
    assert result.data_present is False
    assert result.errors == ["Project doesn't exist or you don't have access to it."]
    assert result.fixture_marker_found is False


def test_403_is_recorded_without_crash(httpx_mock):
    httpx_mock.add_response(status_code=403, json=load_response("forbidden_403.json"))
    result = execute_query(make_spec(), "outsider", "glpat-x", ENDPOINT)
    assert result.http_status == 403
    assert result.data_present is False
    assert result.errors == ["HTTP_403"]


def test_429_then_200_backoff_occurred(httpx_mock, monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(runner.time, "sleep", lambda s: sleeps.append(s))
    httpx_mock.add_response(status_code=429, json=load_response("rate_limited.json"))
    httpx_mock.add_response(json=load_response("ok_data.json"))
    result = execute_query(make_spec(), "guest", "glpat-a", ENDPOINT)
    assert result.http_status == 200
    assert result.data_present is True
    assert result.errors == []
    assert len(sleeps) == 1
    assert 1.0 <= sleeps[0] <= 1.5
    assert len(httpx_mock.get_requests()) == 2


def test_429_exhausted_records_rate_limited(httpx_mock, monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(runner.time, "sleep", lambda s: sleeps.append(s))
    for _ in range(4):
        httpx_mock.add_response(status_code=429, json=load_response("rate_limited.json"))
    result = execute_query(make_spec(), "guest", "glpat-a", ENDPOINT)
    assert result.http_status == 429
    assert result.data_present is False
    assert result.errors == ["RATE_LIMITED"]
    assert len(sleeps) == 3
    assert 1.0 <= sleeps[0] <= 1.5
    assert 2.0 <= sleeps[1] <= 2.5
    assert 4.0 <= sleeps[2] <= 4.5
    assert len(httpx_mock.get_requests()) == 4


def test_5xx_exhausted_records_after_retries(httpx_mock, monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(runner.time, "sleep", lambda s: sleeps.append(s))
    for _ in range(4):
        httpx_mock.add_response(status_code=502, text="bad gateway")
    result = execute_query(make_spec(), "guest", "glpat-a", ENDPOINT)
    assert result.http_status == 502
    assert result.errors == ["HTTP_502_AFTER_RETRIES"]
    assert len(sleeps) == 3


def test_malformed_json_recorded_gracefully(httpx_mock):
    raw = (FIXTURES / "malformed.json").read_text(encoding="utf-8")
    httpx_mock.add_response(status_code=200, text=raw)
    result = execute_query(make_spec(), "anonymous", None, ENDPOINT)
    assert result.http_status == 200
    assert result.data_present is False
    assert result.errors and result.errors[0].startswith("MALFORMED_JSON")
    assert result.response_sha256 == hashlib.sha256(raw.encode()).hexdigest()


def test_run_matrix_resume_skips_existing(httpx_mock):
    result = run_matrix(
        [make_spec()],
        roles=["anonymous"],
        tokens={"anonymous": None},
        endpoint=ENDPOINT,
        existing_keys={("serverVersion", "anonymous")},
    )
    assert result == []
    assert httpx_mock.get_requests() == []


def test_run_matrix_refuses_mutation_without_opt_in(httpx_mock):
    mutation = QuerySpec(
        field="noopMutation",
        query="mutation { noopMutation }",
        skipped_reason=None,
        depth=1,
        is_mutation=True,
    )
    result = run_matrix(
        [mutation],
        roles=["anonymous"],
        tokens={"anonymous": None},
        endpoint=ENDPOINT,
        include_mutations=False,
    )
    assert result == []
    assert httpx_mock.get_requests() == []

    httpx_mock.add_response(json={"data": {"noopMutation": True}})
    result = run_matrix(
        [mutation],
        roles=["anonymous"],
        tokens={"anonymous": None},
        endpoint=ENDPOINT,
        include_mutations=True,
        allowlist={"noopMutation"},
    )
    assert len(result) == 1 and result[0].data_present is True
    assert json.loads(httpx_mock.get_requests()[0].content)["query"].startswith("mutation")


def test_run_matrix_records_result_via_callback(httpx_mock):
    httpx_mock.add_response(json=load_response("ok_data.json"))
    seen = []
    results = run_matrix(
        [make_spec()],
        roles=["anonymous"],
        tokens={"anonymous": None},
        endpoint=ENDPOINT,
        on_result=seen.append,
    )
    assert len(results) == 1
    assert len(seen) == 1
    assert seen[0].field_name == "serverVersion"
