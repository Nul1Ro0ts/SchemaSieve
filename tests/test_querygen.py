"""Query generation tests against tests/fixtures/schema_sample.json."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from schemasieve.fixtures import FixtureMap, decode_global_id, encode_global_id
from schemasieve.models import QuerySpec
from schemasieve.querygen import dedupe_queries, generate_queries
from schemasieve.schema import build_schema_model

FIXTURES = Path(__file__).parent / "fixtures"


def load_schema():
    payload = json.loads((FIXTURES / "schema_sample.json").read_text(encoding="utf-8"))
    return build_schema_model(payload["data"])


def make_fixtures() -> FixtureMap:
    return FixtureMap(
        project_path="schemasieve-fixture/target",
        group_path="schemasieve-fixture",
        issue_iid=1,
        merge_request_iid=1,
        snippet_id=1,
        pipeline_id=1,
        variable_key="SCHEMASIEVE_VAR",
        project_global_id="gid://gitlab/Project/1",
        marker="MARK-TEST-123",
    )


def by_field(specs):
    return {s.field: s for s in specs}


def test_scalar_union_and_scalar_list_rendering():
    specs = by_field(generate_queries(load_schema(), make_fixtures(), depth=2))
    assert specs["serverVersion"].query == "query { serverVersion }"
    assert specs["labels"].query == "query { labels }"
    assert specs["searchResult"].query == "query { searchResult { __typename } }"
    assert specs["optionalQuery"].query == "query { optionalQuery }"
    assert specs["serverVersion"].skipped_reason is None


def test_object_rendering_at_depth_zero():
    specs = by_field(generate_queries(load_schema(), make_fixtures(), depth=0))
    project = specs["project"]
    assert project.runnable
    assert project.query == (
        'query { project(fullPath: "schemasieve-fixture/target") { id name } }'
    )
    assert "issues" not in project.query
    assert project.arguments == {"fullPath": "schemasieve-fixture/target"}


def test_connection_rendering_nodes_and_first():
    specs = by_field(generate_queries(load_schema(), make_fixtures(), depth=2))
    projects = specs["projects"]
    assert projects.runnable
    assert projects.query.startswith("query { projects(first: 1) { nodes { ")
    assert "id name" in projects.query
    assert projects.arguments == {"first": 1}
    assert specs["project"].query.count("issues(first: 1)") == 1


def test_recursive_selection_and_cycle_prevention():
    specs = by_field(generate_queries(load_schema(), make_fixtures(), depth=2))
    project_query = specs["project"].query
    assert "owner { id name }" in project_query
    assert "issues(first: 1) { nodes {" in project_query
    assert "parent" not in project_query
    assert "author" in project_query
    inner = project_query.split("issues(first: 1) { nodes { ", 1)[1]
    assert "project {" not in inner


def test_required_argument_skip_has_reason():
    specs = by_field(generate_queries(load_schema(), make_fixtures(), depth=2))
    search = specs["search"]
    assert search.query == ""
    assert search.skipped_reason == "missing required argument: query"
    assert not search.runnable


def test_global_id_encode_decode_and_argument_recording():
    fixture = make_fixtures()
    encoded = fixture.project_gid_b64
    decoded = decode_global_id(encoded)
    assert decoded == {
        "type": "Project",
        "number": 1,
        "gid": "gid://gitlab/Project/1",
    }
    assert encode_global_id("gid://gitlab/Issue/42") == "Z2lkOi8vZ2l0bGFiL0lzc3VlLzQy"
    assert decode_global_id("not-a-gid") is None

    specs = by_field(generate_queries(load_schema(), fixture, depth=1))
    issue = specs["issue"]
    assert issue.runnable
    assert f'issue(id: "{encoded}")' in issue.query
    assert issue.arguments == {"id": encoded}
    assert issue.decoded_global_id is not None
    assert issue.decoded_global_id["type"] == "Project"
    assert issue.decoded_global_id["number"] == 1


def test_dedupe_identical_queries_and_duplicate_root_field():
    schema = load_schema()
    server = copy.deepcopy(
        next(f for f in schema.types["Query"].fields if f.name == "serverVersion")
    )
    schema.types["Query"].fields.append(server)
    specs = generate_queries(schema, make_fixtures(), depth=1)
    servers = [s for s in specs if s.field == "serverVersion"]
    assert len(servers) == 2
    assert servers[0].runnable
    assert servers[1].query == ""
    assert servers[1].skipped_reason == "duplicate query"
    runnable_queries = [s.query for s in specs if s.runnable]
    assert len(runnable_queries) == len(set(runnable_queries))

    manual = dedupe_queries(
        [
            QuerySpec(field="a", query="query { a }", skipped_reason=None, depth=1),
            QuerySpec(field="b", query="query { a }", skipped_reason=None, depth=1),
        ]
    )
    assert manual[0].runnable and manual[1].skipped_reason == "duplicate query"


def test_mutations_are_skipped_by_default_and_gated_by_allowlist():
    schema = load_schema()
    fixture = make_fixtures()
    default = generate_queries(schema, fixture, depth=1)
    mutations = [s for s in default if s.is_mutation]
    assert {m.field for m in mutations} == {
        "noopMutation",
        "otherMutation",
        "createIssue",
    }
    assert all(not m.runnable for m in mutations)
    assert all(
        m.skipped_reason == "mutations disabled (opt-in required)" for m in mutations
    )

    opted = by_field(
        generate_queries(
            schema,
            fixture,
            depth=1,
            include_mutations=True,
            allowlist={"noopMutation", "createIssue"},
        )
    )
    assert opted["noopMutation"].runnable
    assert opted["noopMutation"].query == "mutation { noopMutation }"
    assert opted["otherMutation"].skipped_reason == "mutation not in allowlist"
    assert (
        opted["createIssue"].skipped_reason == "missing required argument: input"
    )


def test_max_root_fields_limit_and_skip_reason_invariant():
    specs = generate_queries(load_schema(), make_fixtures(), depth=1, max_root_fields=2)
    query_specs = [s for s in specs if not s.is_mutation]
    assert len(query_specs) == 2
    for spec in specs:
        if spec.runnable:
            assert spec.query.split(" ", 1)[0] in {"query", "mutation"}
        else:
            assert spec.skipped_reason
            assert spec.query == ""
