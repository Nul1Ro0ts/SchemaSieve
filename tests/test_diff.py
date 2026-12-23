"""Permission-matrix diff tests: one synthetic matrix per flag class."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from schemasieve.diff import (
    DiffError,
    ExpectedMatrix,
    diff_results,
    load_expected_matrix,
)
from schemasieve.models import ExpectedRule, Flag, QuerySpec, Result
from schemasieve.report import render_report, write_reports

MARK = "MARK-UNIQUE-7f3a"


def _rule(
    field: str,
    min_role: str,
    group: str,
    feature_flag: str | None = None,
    sensitive: bool = False,
) -> ExpectedRule:
    return ExpectedRule(
        field_name=field,
        min_role=min_role,
        group=group,
        feature_flag=feature_flag,
        sensitive=sensitive,
    )


def make_expected() -> ExpectedMatrix:
    return ExpectedMatrix(
        group_min_roles={
            "public_metadata": "anonymous",
            "confidential_issues": "reporter",
            "ci_variables": "maintainer",
            "flagged": "reporter",
        },
        group_rules={
            "project": _rule("project", "anonymous", "public_metadata"),
            "issue": _rule("issue", "reporter", "confidential_issues"),
            "variables": _rule(
                "variables", "maintainer", "ci_variables", sensitive=True
            ),
            "flaggedField": _rule(
                "flaggedField", "reporter", "flagged", feature_flag="demo_flag"
            ),
        },
    )


def make_query(field: str, decoded: dict | None = None) -> QuerySpec:
    return QuerySpec(
        field=field,
        query=f"query {{ {field} }}",
        skipped_reason=None,
        depth=2,
        decoded_global_id=decoded,
    )


def make_result(
    field: str,
    role: str,
    data_present: bool,
    body: str = "",
    errors: list[str] | None = None,
    status: int = 200,
) -> Result:
    sha = hashlib.sha256(body.encode("utf-8")).hexdigest() if body else "0" * 64
    return Result(
        field_name=field,
        role=role,
        http_status=status,
        data_present=data_present,
        fixture_marker_found=MARK in body,
        errors=list(errors or []),
        elapsed_ms=1.0,
        response_sha256=sha,
        response_body=body,
    )


def _issue_body() -> str:
    return json.dumps({"data": {"issue": {"id": "gid://gitlab/Issue/1", "title": MARK}}})


def _nested_body() -> str:
    return json.dumps(
        {
            "data": {
                "project": {
                    "issues": {
                        "nodes": [{"confidential": True, "title": MARK}]
                    }
                }
            }
        }
    )


def _error_body() -> str:
    return json.dumps(
        {"data": {"issue": None}, "errors": [{"message": f"resolver failed title={MARK}"}]}
    )


CASES = [
    pytest.param(
        [make_result("issue", "guest", True, _issue_body())],
        {"issue": make_query("issue")},
        "AUTHZ_LEAK",
        "high",
        "confirmed",
        id="AUTHZ_LEAK",
    ),
    pytest.param(
        [make_result("issue", "guest", True, _issue_body())],
        {
            "issue": make_query(
                "issue",
                decoded={
                    "type": "Project",
                    "number": 1,
                    "gid": "gid://gitlab/Project/1",
                    "arg": "id",
                },
            )
        },
        "IDOR_CANDIDATE",
        "high",
        "confirmed",
        id="IDOR_CANDIDATE",
    ),
    pytest.param(
        [make_result("project", "anonymous", True, _nested_body())],
        {"project": make_query("project")},
        "NESTED_LEAK",
        "high",
        "confirmed",
        id="NESTED_LEAK",
    ),
    pytest.param(
        [
            make_result(
                "issue",
                "guest",
                False,
                _error_body(),
                errors=[f"resolver failed title={MARK}"],
            )
        ],
        {"issue": make_query("issue")},
        "ERROR_DATA_LEAK",
        "high",
        "confirmed",
        id="ERROR_DATA_LEAK",
    ),
    pytest.param(
        [
            make_result(
                "flaggedField",
                "reporter",
                True,
                json.dumps({"data": {"flaggedField": {"title": MARK}}}),
            )
        ],
        {"flaggedField": make_query("flaggedField")},
        "FLAG_OFF_LEAK",
        "medium",
        "confirmed",
        id="FLAG_OFF_LEAK",
    ),
    pytest.param(
        [
            make_result("issue", "guest", False, json.dumps({"data": {"issue": None}}), status=403),
            make_result("issue", "reporter", True, json.dumps({"data": {"issue": {"id": "x"}}})),
        ],
        {"issue": make_query("issue")},
        "EXISTENCE_ORACLE",
        "medium",
        "candidate",
        id="EXISTENCE_ORACLE",
    ),
    pytest.param(
        [
            make_result(
                "variables",
                "developer",
                True,
                json.dumps({"data": {"variables": {"value": MARK}}}),
            )
        ],
        {"variables": make_query("variables")},
        "AUTHZ_LEAK",
        "critical",
        "confirmed",
        id="AUTHZ_LEAK_sensitive_critical",
    ),
]


@pytest.mark.parametrize(
    "results,queries,expected_class,expected_severity,expected_confidence", CASES
)
def test_one_class_per_synthetic_matrix(
    results, queries, expected_class, expected_severity, expected_confidence
):
    flags = diff_results(
        results,
        make_expected(),
        run_id=1,
        marker=MARK,
        queries_by_field=queries,
    )
    assert [f.flag_class for f in flags] == [expected_class]
    flag = flags[0]
    assert flag.severity == expected_severity
    assert flag.confidence == expected_confidence
    assert flag.evidence["query"] == queries[results[0].field_name].query
    assert flag.evidence["expected_role"]
    assert flag.evidence["role"] == results[0].role
    assert flag.evidence["response_sha256"]


def test_compliant_matrix_produces_zero_flags():
    results = [
        make_result(
            "project",
            "anonymous",
            True,
            json.dumps({"data": {"project": {"id": "1", "name": "target"}}}),
        ),
        make_result(
            "issue",
            "guest",
            False,
            json.dumps(
                {"data": {"issue": None}, "errors": [{"message": "Project doesn't exist or you don't have access to it."}]}
            ),
            errors=["Project doesn't exist or you don't have access to it."],
        ),
        make_result(
            "issue",
            "reporter",
            True,
            json.dumps({"data": {"issue": {"id": "1", "title": MARK}}}),
        ),
        make_result("variables", "developer", False, json.dumps({"data": {"variables": None}})),
        make_result(
            "variables",
            "maintainer",
            True,
            json.dumps({"data": {"variables": {"nodes": []}}}),
        ),
    ]
    flags = diff_results(
        results,
        make_expected(),
        run_id=2,
        marker=MARK,
        queries_by_field={
            "project": make_query("project"),
            "issue": make_query("issue"),
            "variables": make_query("variables"),
        },
    )
    assert flags == []


def test_ranking_places_critical_confirmed_before_high():
    results = [
        make_result("issue", "guest", True, _issue_body()),
        make_result(
            "variables",
            "developer",
            True,
            json.dumps({"data": {"variables": {"value": MARK}}}),
        ),
    ]
    flags = diff_results(
        results,
        make_expected(),
        run_id=3,
        marker=MARK,
        queries_by_field={
            "issue": make_query("issue"),
            "variables": make_query("variables"),
        },
    )
    assert [f.flag_class for f in flags] == ["AUTHZ_LEAK", "AUTHZ_LEAK"]
    assert flags[0].severity == "critical"
    assert flags[0].rank == 1
    assert flags[1].severity == "high"
    assert flags[1].rank == 2


def test_load_expected_matrix_override_beats_group_and_rejects_bad_role(tmp_path):
    good = tmp_path / "expected.yaml"
    good.write_text(
        "groups:\n"
        "  public_metadata:\n"
        "    min_role: anonymous\n"
        "    fields: [project]\n"
        "  confidential_issues:\n"
        "    min_role: reporter\n"
        "    fields: [issue]\n"
        "overrides:\n"
        "  Query.project:\n"
        "    min_role: guest\n",
        encoding="utf-8",
    )
    matrix = load_expected_matrix(good)
    resolved = matrix.resolve("project")
    assert resolved is not None
    assert resolved.min_role == "guest"
    assert resolved.is_override is True
    assert matrix.resolve("issue").min_role == "reporter"

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "groups:\n  x:\n    min_role: wizard\n    fields: [project]\n",
        encoding="utf-8",
    )
    with pytest.raises(DiffError):
        load_expected_matrix(bad)

    shipped = load_expected_matrix(Path(__file__).parent.parent / "expected_matrix.yaml")
    assert shipped.resolve("project") is not None
    assert shipped.resolve("issue") is not None


def test_report_drafts_redact_tokens(tmp_path):
    query = 'query { issue(id: "Z2lk") { id title } }'
    body = json.dumps(
        {
            "data": {
                "issue": {
                    "title": MARK,
                    "note": "Authorization: Bearer glpat-SUPERSECRETTOKEN123456",
                }
            }
        }
    )
    result = make_result("issue", "guest", True, body)
    flags = diff_results(
        [result],
        make_expected(),
        run_id=9,
        marker=MARK,
        queries_by_field={"issue": make_query("issue")},
    )
    assert len(flags) == 1
    flag = flags[0]
    flag.evidence["query"] = query
    flag.evidence["response_excerpt"] = body
    text = render_report(
        flag,
        endpoint="https://gitlab.com/api/graphql",
        fixture_project="schemasieve-fixture/target",
        fixture_group="schemasieve-fixture",
    )
    assert "DRAFT — VERIFY BEFORE SUBMISSION" in text
    assert "glpat-" not in text
    assert "REDACTED" in text
    assert "## Steps to Reproduce" in text
    assert "## Attachments" in text
    assert f"GraphQL issue leaks confidential_issues to guest" in text

    paths = write_reports([flag], tmp_path, fixture_project="schemasieve-fixture/target")
    assert len(paths) == 1
    name = paths[0].name
    assert name.startswith("high_issue_guest_")
    assert name.endswith(".md")
    assert "glpat-" not in paths[0].read_text(encoding="utf-8")
