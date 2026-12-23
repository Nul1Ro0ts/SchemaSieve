# SchemaSieve

<img width="1344" height="756" alt="image" src="https://github.com/user-attachments/assets/2ae2f852-e195-4d86-bbd1-96148c033afa" />


SchemaSieve is a read-only CLI scanner for GitLab's GraphQL API. It introspects
the schema, generates one minimal depth-limited query per root field, executes
that query as seven roles (anonymous through owner), diffs the observed access
against an expected permission matrix, and drafts HackerOne-style reports for
every suspected field-level authorization leak.

Reports are written locally with a `DRAFT — VERIFY BEFORE SUBMISSION` banner.
SchemaSieve never submits anything and never executes mutations by default.

---

## 1. Pipeline

```
ingest  ->  generate  ->  run  ->  diff  ->  report
  |            |            |       |          |
schema      queries.json  results  flags    reports/*.md
state       state/        SQLite + SQLite   (one draft per flag)
                         response spool
```

- `ingest` fetches GitLab's GraphQL schema by introspection and falls back to the
  published SDL dump if introspection is refused. Parsed schema is cached in
  `state/schema_parsed.json`.
- `generate` walks every root query/mutation field and renders the smallest
  valid selection set, substituting fixture identifiers for required arguments.
  Unrenderable fields are recorded with a skip reason.
- `run` POSTs each runnable query under each role with an explicit timeout,
  bounded concurrency, a per-worker request floor, retry/backoff, and resumable
  storage keyed by `(field, role)`.
- `diff` compares stored results to `expected_matrix.yaml` and classifies
  findings into six flag classes.
- `report` renders one markdown draft per flag into `reports/`.

---

## 2. Requirements

- Python 3.11+ (developed and tested on Python 3.14)
- Dependencies (installed by the package): `httpx`, `pyyaml`, `pytest`,
  `pytest-httpx`

---

## 3. Install

```bash
cd /home/nul1/schemasieve
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/schemasieve --help
```

The console script `schemasieve` is installed into `.venv/bin`.

---

## 4. Configuration

Copy the example and edit the fixture identifiers:

```bash
cp config.example.yaml config.yaml
```

`config.yaml` contains **no secrets**. Tokens are read only from environment
variables:

| Role | Environment variable |
|---|---|
| `anonymous` | none — no `Authorization` header is sent |
| `outsider` | `SCHEMASIEVE_TOKEN_OUTSIDER` |
| `guest` | `SCHEMASIEVE_TOKEN_GUEST` |
| `reporter` | `SCHEMASIEVE_TOKEN_REPORTER` |
| `developer` | `SCHEMASIEVE_TOKEN_DEVELOPER` |
| `maintainer` | `SCHEMASIEVE_TOKEN_MAINTAINER` |
| `owner` | `SCHEMASIEVE_TOKEN_OWNER` |

Each token needs the `read_api` scope. `outsider` must be a real authenticated
GitLab account that is **not** a member of the fixture group or project.
`config.yaml` references the six variables through `${VAR}` placeholders; a
missing variable is reported as one actionable error line at load time.

Additional values:

- `gitlab.endpoint` — GraphQL endpoint (default `https://gitlab.com/api/graphql`)
- `gitlab.fixture_project` / `gitlab.fixture_group` — fixture namespace used for
  `fullPath`/`groupPath` arguments and report metadata
- `gitlab.request_timeout_s` — explicit timeout on every HttpClient call
  (default `30`)
- `gitlab.min_interval_ms` — per-worker floor; values below `150` are clamped up
  to `150`
- `fixture_ids.issue_iid`, `merge_request_iid`, `snippet_id`, `pipeline_id`,
  `variable_key` — fixture identifiers
- `fixture_ids.global_id` — base `gid://gitlab/<Type>/<number>` encoded to base64
  whenever a root field requires an `id` argument (default
  `gid://gitlab/Project/1`)
- `fixture_ids.marker` — optional literal marker; if empty,
  `fixture_marker_env` (default `SCHEMASIEVE_FIXTURE_MARKER`) is read from the
  environment at run time
- `querygen.depth` — query selection depth (default `2`)
- `querygen.max_root_fields` — cap on root query fields processed (`0` = no cap)
- `querygen.max_nested_fields` — nested object/connection cap per object
  (default `8`, `0` = unlimited)
- `querygen.arg_overrides` — map of required argument name to fixture literal.
  Overrides beat the built-in `fullPath` / `groupPath` / `iid` / `first` / `id`
  values and exist so new schema fields with other required arguments can be
  queried without a code change (for example `projectPath: "group/project"` or
  `name: "fixture"`)
- `enabled_feature_flags` — feature flags considered ON for `FLAG_OFF_LEAK`
  detection; any matrix entry with a `feature_flag` not listed here is treated
  as OFF

Set a fixture-unique marker and make sure it appears in fixture object data so
findings can be `confirmed`:

```bash
export SCHEMASIEVE_FIXTURE_MARKER="SS-MARKER-<random>"
```

Put the same token in a fixture object field that generated queries select (for
example the fixture project's description or a fixture issue title).

### 4.1 `expected_matrix.yaml`

This file is the tool's judgment layer. It maps root fields and
`Type.field` entries to the minimum role that should have access:

```yaml
groups:
  confidential_issues:
    min_role: reporter
    sensitive: false
    fields: [issue, Issue.confidential, Issue.title]
overrides:
  Query.project:
    min_role: guest
```

`sensitive: true` escalates an `AUTHZ_LEAK` to `critical`. A group or override
may also set `feature_flag: "<name>"` for flag-gated fields.

Overrides beat group defaults. A field absent from both sections produces no
findings (except an error-body marker leak, which is always reported).

**The shipped matrix is a reviewed baseline only.** GitLab ships permission and
visibility changes regularly. Re-verify every row against the current GitLab
permission docs and GraphQL API reference before trusting a finding.

### 4.2 `mutation_allowlist.yaml`

Mutations are skipped unless **both** `--include-mutations` is passed **and**
the root field name appears in `allowed`. The shipped allowlist is empty. Keep
it empty for routine read-only scans; add a mutation only when a specific
read-only-shaped mutation is deliberately approved for the fixture project.

---

## 5. Repository layout

```
schemasieve/
  pyproject.toml
  README.md
  config.example.yaml
  config.yaml
  expected_matrix.yaml
  mutation_allowlist.yaml
  schemasieve/
    __init__.py
    cli.py
    schema.py
    querygen.py
    fixtures.py
    runner.py
    diff.py
    report.py
    db.py
    models.py
  tests/
    test_querygen.py
    test_runner.py
    test_diff.py
    fixtures/
      schema_sample.json
      responses/*.json
```

Module roles: `cli.py` is the argparse entrypoint for the seven subcommands;
`schema.py` handles introspection and the SDL fallback parser; `querygen.py`
renders minimal depth-limited queries; `fixtures.py` holds roles, config/token
loading, redaction, and global IDs; `runner.py` runs the threaded executor with
retry/backoff and the per-worker rate floor; `diff.py` compares against the
matrix and classifies flags; `report.py` renders markdown drafts; `db.py` owns
SQLite state and the response spool; `models.py` holds the shared dataclasses.

---

## 6. CLI reference

Global options may be placed before or after the subcommand:

```
--config PATH        config.yaml path (default: config.yaml)
--state-dir DIR      state directory (default: state)
--reports-dir DIR    report output directory (default: reports)
--verbose            per-request logging on stderr; tokens redacted
--version            print version
```

| Command | Options | One-line summary printed |
|---|---|---|
| `init` | `--expected PATH`, `--allowlist PATH` | state ready, token count, config/matrix validity |
| `ingest` | `--force` | schema type/root counts and source |
| `generate` | `--depth N`, `--include-mutations`, `--allowlist PATH` | runnable/skipped query counts |
| `run` | `--concurrency N`, `--force`, `--role ROLE`, `--include-mutations`, `--allowlist PATH` | run id, executed count, resumed-skipped, roles |
| `diff` | `--expected PATH`, `--run-id N` | result count, flags by class, confirmed count |
| `report` | `--run-id N` | number of drafts and output directory |
| `status` | none | latest run: queries, skips, results, flags, finished time |

All modules log through `logging`; the CLI prints exactly one summary line for
each successful command and one `error: ...` line on failure (exit code `1`).

---

## 7. How detection works

### 7.1 Query generation

- Scalars and enums: field name only.
- Objects/interfaces at remaining depth `0`: `{ id <one preferred scalar> }`
  (falls back to any available scalar when `id` is absent).
- Objects/interfaces at remaining depth `> 0`: `id`, one marker-friendly scalar,
  sensitive indicator scalars (`confidential`, `masked`, `protected`, `hidden`,
  `private`, `visibility`, `admin`), plus up to `max_nested_fields` nested
  object/connection fields. Connections are prioritized.
- Connections render `{ nodes { ... } }`, adding `first: 1` when the field
  accepts it.
- `seen` is tracked per branch, so recursive types are cut before they cycle.
- Required arguments without a fixture value cause the field to be skipped with
  `missing required argument: <names>`.
- Identical query strings are deduplicated; later duplicates are recorded as
  `duplicate query`.
- Mutations are recorded as skipped unless opted in and allowlisted.

### 7.2 Execution

- Explicit timeout on every request (default 30 s).
- Retry up to 4 attempts on HTTP 429/5xx and network errors with exponential
  backoff `2**attempt + uniform(0, 0.5)` seconds.
- Per-worker inter-request floor: `max(config.min_interval_ms, 150)` ms.
- Bounded `ThreadPoolExecutor`, default concurrency `3`, clamped to `1..8`.
- Faults never abort a run: each becomes a result row (`RATE_LIMITED`,
  `HTTP_<status>_AFTER_RETRIES`, `MALFORMED_JSON`, `NETWORK_ERROR`,
  `HTTP_<status>`).
- Resumable: stored `(field, role)` rows are skipped unless `--force`.
- Every response body and error string is redacted before storage.
- `data_present` means the root field value is non-null.
- `fixture_marker_found` means the configured marker (or fixture path/key
  needle) appears in the response text.

### 7.3 Flag classes

One flag is emitted per `(field, role)` row at the highest-priority applicable
class. Confidence is `confirmed` only when the fixture-unique marker is present
in the response body (or in error text for `ERROR_DATA_LEAK`).

| Class | Trigger | Severity | Confidence |
|---|---|---|---|
| `ERROR_DATA_LEAK` | marker appears in GraphQL error messages | `high` | `confirmed` when marker present |
| `IDOR_CANDIDATE` | role below minimum receives data for a query that used a client-supplied global ID | `high` | marker present |
| `AUTHZ_LEAK` | role below minimum receives data (non-ID query) | `critical` if field/group is `sensitive`, else `high` | marker present |
| `EXISTENCE_ORACLE` | role below minimum gets 403 or a permission error while an allowed role receives data | `medium` | candidate unless marker present |
| `NESTED_LEAK` | allowed root role receives nested connection nodes with a restricted indicator (`confidential`/`masked`/`protected` true) below that group's minimum role | `high` | marker present |
| `FLAG_OFF_LEAK` | allowed role receives data for a field whose configured `feature_flag` is not in `enabled_feature_flags` | `medium` | marker present |

Flags are ranked by severity (`critical`, `high`, `medium`, `low`), then
confirmed before candidate, then class order, field name, role rank.

### 7.4 Reports

- Filename: `<severity>_<field>_<role>_<short-hash>.md`, where the short hash is
  the first 8 hex chars of the stored response SHA-256.
- Sections: Summary, Environment, Steps to Reproduce (exact GraphQL query plus a
  curl replay with the token placeholder `<REDACTED:SCHEMASIEVE_TOKEN_ROLE>`),
  Expected Behavior, Actual Behavior (redacted excerpt), Impact, Suggested
  Remediation, Attachments (SHA-256, run id, flag rank).
- Every report opens with `> **DRAFT — VERIFY BEFORE SUBMISSION**`.
- Tokens matching `glpat-...` or any exported token value are replaced with
  `<REDACTED_TOKEN>` in reports, logs, SQLite values, and spooled responses.

---

## 8. State and resumability

`state/` contains:

- `schema_parsed.json` — parsed schema model used by `generate`
- `schema.json` — raw introspection payload, or a source/hash marker for SDL
- `schema.graphql` — raw SDL when the fallback path was used
- `queries.json` — generated query specs, skip reasons, arguments, decoded
  global IDs
- `schemasieve.db` — SQLite tables `runs`, `fields`, `results`, `flags`
- `responses/<run_id>/<role>/<field>.json` — redacted response bodies

A run is keyed by `(schema_hash, config_hash)`. If an unfinished run exists for
the same pair, `run` resumes it; stored `(field, role)` rows are skipped unless
`--force`. `diff` and `report` default to the latest run and accept `--run-id`.

---

## 9. Safety controls

- Read-only by default. Mutations require both `--include-mutations` and a name
  in `mutation_allowlist.yaml`; the runner refuses anything else.
- Secrets live only in `SCHEMASIEVE_TOKEN_*` environment variables.
- Redaction is applied at every boundary: logs, DB rows, response spool, flag
  evidence, and rendered reports.
- Reports are local drafts only; nothing is submitted to HackerOne.

---

## 10. Tests and verification status

Run the test suite:

```bash
cd /home/nul1/schemasieve
.venv/bin/pytest
```

Expected result:

```
31 passed
```

Coverage:

- `tests/test_querygen.py` (9 tests): scalar/union/list rendering, depth-0
  object form, connection rendering with `first: 1`, recursion and cycle
  prevention, required-argument skip reasons, global-ID encode/decode and
  argument recording, deduplication, mutation opt-in + allowlist gating,
  `max_root_fields`, skip-reason invariant.
- `tests/test_runner.py` (11 tests): 200 data/marker/hash, anonymous header
  absence, token header + log redaction, 200 with GraphQL errors, 403, 429 then
  200 with backoff timing, 429 exhaustion, 5xx exhaustion, malformed JSON,
  resume skip, mutation refusal/opt-in, result callback.
- `tests/test_diff.py` (11 tests): one synthetic matrix per flag class
  (`AUTHZ_LEAK`, `IDOR_CANDIDATE`, `NESTED_LEAK`, `ERROR_DATA_LEAK`,
  `FLAG_OFF_LEAK`, `EXISTENCE_ORACLE`), sensitive critical escalation, clean
  zero-flag matrix, ranking order, expected-matrix override and invalid-role
  rejection, report redaction/filename/sections.

Verified on this bench:

- Live anonymous introspection against `https://gitlab.com/api/graphql`:
  `ingest` produced 4,980 types, 184 query fields, 787 mutation fields
  (`state/schema_parsed.json`, `state/schema.json`).
- `generate` on the live schema (depth 2): 148 runnable queries, 823 skipped
  (787 mutations), 148 unique query strings, 0 mutations runnable.
- SDL fallback parser unit-checks with a synthetic SDL document (types, unions,
  enums, args, deprecations).
- End-to-end `init -> generate -> run -> diff -> report -> status` against a
  local mock GraphQL server in `/tmp/opencode/schemasieve-smoke`: 63 results,
  six flags (3 `IDOR_CANDIDATE`, 3 `NESTED_LEAK`, all confirmed), six report
  drafts, token grep clean across reports/DB/spool.

Not verified on this bench:

- A live authenticated `run` against a real GitLab fixture group/project. The
  bench has no fixture namespace or seven real account tokens, so only dummy
  tokens and the local mock server were used. Exact command in §12.1.

---

## 11. Expected-matrix maintenance

Before each campaign:

1. Open GitLab's current permissions documentation and GraphQL API reference.
2. Update `expected_matrix.yaml` rows and `enabled_feature_flags`.
3. Re-run `diff` against existing results (`diff` does not require re-running
   requests) and review changed flags.
4. Treat every `confirmed` flag as a lead, not a submission: reproduce it
   manually and verify the role boundary before filing.

---

## 12. Runbook

### 12.1 One-time bench setup

1. Create the fixture group and project (for example
   `schemasieve-fixture/target`) with the fixture object referenced by
   `fixture_ids` (issue IID 1, merge request IID 1, snippet 1, pipeline 1, CI
   variable `SCHEMASIEVE_VAR`).
2. Create six accounts covering `outsider`, `guest`, `reporter`, `developer`,
   `maintainer`, `owner`. Add five of them to the fixture project at the
   corresponding access level; keep `outsider` outside both group and project.
3. Create a `read_api` personal access token for each of the six accounts and
   export them in the shell only (never write them to `config.yaml`):

   ```bash
   export SCHEMASIEVE_TOKEN_OUTSIDER="glpat-..."
   export SCHEMASIEVE_TOKEN_GUEST="glpat-..."
   export SCHEMASIEVE_TOKEN_REPORTER="glpat-..."
   export SCHEMASIEVE_TOKEN_DEVELOPER="glpat-..."
   export SCHEMASIEVE_TOKEN_MAINTAINER="glpat-..."
   export SCHEMASIEVE_TOKEN_OWNER="glpat-..."
   export SCHEMASIEVE_FIXTURE_MARKER="SS-MARKER-$(date +%s)"
   ```

   Put the marker value into a fixture field selected by generated queries
   (for example the fixture project description or issue title).
4. Configure and validate. Edit `gitlab.fixture_project`,
   `gitlab.fixture_group`, and `fixture_ids` in `config.yaml` first:

   ```bash
   cd /home/nul1/schemasieve
   cp config.example.yaml config.yaml
   .venv/bin/schemasieve init
   ```

5. Fetch the schema:

   ```bash
   .venv/bin/schemasieve ingest
   ```

   Use `.venv/bin/schemasieve ingest --force` to refresh after GitLab schema
   changes.

6. Generate queries and inspect skips:

   ```bash
   .venv/bin/schemasieve generate --depth 2
   .venv/bin/python - <<'PY'
   import json
   specs = json.load(open("state/queries.json"))
   runnable = [s for s in specs if not s["skipped_reason"]]
   print(len(runnable), "runnable of", len(specs))
   for s in specs:
       if s["skipped_reason"] and "missing required argument" in s["skipped_reason"]:
           print(s["field"], "-", s["skipped_reason"])
   PY
   ```

   For fields skipped on a required argument other than `fullPath`, `groupPath`,
   `iid`, `first`, or `id`, add an entry under `querygen.arg_overrides` in
   `config.yaml` and regenerate.

7. Execute the role matrix (resumable):

   ```bash
   .venv/bin/schemasieve run --concurrency 3
   .venv/bin/schemasieve run --force
   .venv/bin/schemasieve run --role anonymous
   .venv/bin/schemasieve --verbose run --concurrency 2
   ```

   The first command resumes after an interruption (stored rows are skipped).
   `--force` re-executes every row, `--role` limits the run to one role, and
   `--verbose` enables redacted per-request logging.

8. Diff and draft reports:

   ```bash
   .venv/bin/schemasieve diff
   .venv/bin/schemasieve report
   .venv/bin/schemasieve status
   ls -1 reports/
   ```

9. Review and reproduce findings manually. Reports are drafts; do not submit
   without verification. Re-check the fixture marker was actually present (a
   `candidate` flag means the marker was absent and confidence is lower).

### 12.2 Mutation opt-in workflow (only when explicitly required)

1. Edit `mutation_allowlist.yaml` and list the exact mutation root field name
   under `allowed`.
2. Regenerate with opt-in:

   ```bash
   .venv/bin/schemasieve generate --include-mutations
   ```

3. Execute with the same opt-in flag:

   ```bash
   .venv/bin/schemasieve run --include-mutations --role owner
   ```

4. Revert `mutation_allowlist.yaml` to empty after the workflow.

### 12.3 Resuming, re-diffing, and cleanup

Inspect the latest run summary, then target a specific run or reset state:

```bash
.venv/bin/schemasieve status
.venv/bin/schemasieve diff --run-id 2
.venv/bin/schemasieve report --run-id 2
rm -rf state reports
.venv/bin/schemasieve ingest --force
.venv/bin/schemasieve generate
```

`rm -rf state reports` clears generated state only; the source tree stays
intact. The last two commands refresh the schema and regenerate queries from
scratch.

### 12.4 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `missing required token environment variable: SCHEMASIEVE_TOKEN_...` | Token env var unset or empty | Export all six `SCHEMASIEVE_TOKEN_*` variables in the current shell |
| `missing required argument: <name>` skip reason | Schema field gained a required argument with no fixture value | Add `<name>: <value>` under `querygen.arg_overrides` in `config.yaml` and run `generate` again |
| `RATE_LIMITED` or `HTTP_502_AFTER_RETRIES` result rows | Retries exhausted (4 attempts) | Re-run the same `run` command; stored rows are skipped and failed rows are recomputed |
| Flags are `candidate`, not `confirmed` | Marker missing from response | Verify `SCHEMASIEVE_FIXTURE_MARKER` is set and placed in fixture data selected by queries |
| `schema_parsed.json not found` | `generate`/`run` before `ingest` | Run `.venv/bin/schemasieve ingest` first |
| `queries file not found` | `run` before `generate` | Run `.venv/bin/schemasieve generate` first |
| Introspection refused; SDL fallback fails | GitLab introspection disabled and published SDL path moved | Update `SDL_URLS` in `schemasieve/schema.py` to the current published schema path |


## Credits
Nul1Ro0ts - Main Developer
