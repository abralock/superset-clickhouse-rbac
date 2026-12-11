# Design: DefectDojo → Airflow → ClickHouse, with a "review in DefectDojo" link on the dashboard

Date: 2026-12-11 · Status: draft for approval

> **Scope now (user, 2026-12-11): "for now just docker image, mock some data."**
> Phase 1 runs entirely in this project's Docker stack against **mock
> DefectDojo data**, with no real DefectDojo and no prod. The prod cutover
> questions are deferred (§10). Phase 1 details are in §6.6.

## 1. Intent

Security findings move into **DefectDojo**. All scan results are imported
there, and it becomes the only source of truth for findings and their
status. The Superset dashboard keeps showing each division only its own
data, but now reads DefectDojo's data.

**Managers** open the dashboard, spot a finding that is not a real problem,
click its link, land on that finding's page in DefectDojo, and mark it
**false positive** there. Superset itself never changes data. After the next
sync the dashboard shows the new status.

Why: one place to triage (DefectDojo, with its notes, history and
false-positive memory across re-imports), and one dashboard
(Superset, with division RLS) that reflects those decisions.

## 2. Decisions made with the user

| Decision | Choice |
|---|---|
| What happens on click | The manager lands in DefectDojo and marks the false positive there. No write-back from Superset. |
| DefectDojo / Airflow | **Already running** in the corporate network. This project ships **no new images**, only a DAG and config. |
| Versions | **Airflow 2.10**, **DefectDojo 2.40** |
| Old scan table | **Replaced (option A).** Everything now goes through DefectDojo; nothing writes to ClickHouse directly any more. |
| DefectDojo layout | Product Type = **product suite** → Product = **product** → Engagement = **repo** → Test (type) = **defect type** → Finding |
| Division | Not in DefectDojo. Looked up from product suite using `security.product_suites`. |

## 3. Goals, non-goals, anti-goals

**Goals**
- Every DefectDojo finding (excluding duplicates) is in ClickHouse with its current status, product suite, product, repo, defect type and a link back to DefectDojo.
- A status change in DefectDojo appears on the dashboard within **about 15 minutes**.
- Division RLS keeps working with **no change to roles or RLS rules**, in both 6.1 and the prod 4.1.1 Superset.
- The dashboard gains a **findings table with a clickable link** per finding, a **Product** filter and a **defect type** breakdown.

**Non-goals**
- Writing to DefectDojo from Superset (buttons, forms, API calls).
- Real-time updates.
- Single sign-on between Superset and DefectDojo. Managers log into DefectDojo with whatever they use today.
- Syncing DefectDojo user permissions into Superset, or the reverse.
- Shipping or hardening Airflow or DefectDojo images.
- Syncing endpoints, notes, risk-acceptance details or JIRA links.

**Anti-goals (failure even if it "works")**
- A finding ever visible to the wrong division. This includes a stale copy left behind when a Product moves to another Product Type.
- Dashboard counts doubling or flickering because the same finding exists twice.
- The nightly sync deleting findings from the dashboard because DefectDojo returned fewer than it should (permissions, outage, partial page).
- Adding Python packages to the corporate Airflow image.
- Any change that makes a shipped image fail `make scan`.

## 4. Constraints

- **Air-gapped:** the DAG reaches only DefectDojo and ClickHouse, over HTTP(S), possibly behind a corporate CA.
- **Airflow 2.10:**
  - Only the standard library and `requests` (a core Airflow dependency) may be used.
  - No Airflow providers beyond what core Airflow ships.
- **DefectDojo 2.40 API v2.** Verified in the 2.40.0 source:
  - `GET /api/v2/findings/?related_fields=true` nests, for each finding:
    - `related_fields.test.test_type.name`
    - `related_fields.test.engagement.name`
    - `related_fields.test.engagement.product.name`
    - `related_fields.test.engagement.product.prod_type.name`
  - Findings can be ordered with `o=-last_status_update`.
  - `last_status_update` is set by `dojo/finding/helper.py:update_finding_status` on **every status change and on creation**. Status changes are false positive, mitigated, reactivated, risk accepted, out of scope and duplicate.
  - It is **not** set by non-status edits such as severity or title.
  - In 2.40 the API filter on it is a date-range choice, not a precise "since" timestamp.
  - The finding page URL is `/finding/<id>`.
  - The API only returns findings the token's user may see. The sync user therefore needs read access to **all** products.
- **Superset (both 4.1.1 and 6.1.0), verified in source:**
  - The table chart has a chart-level **"Render columns in HTML format"** checkbox, which defaults to on.
  - Cell HTML passes through `sanitizeHtml` (the js-xss whitelist). It keeps `<a href target title>` and strips scripts and event handlers.
- **ClickHouse:**
  - 25.8 in this project. The prod version is **unknown**. The design needs `ReplacingMergeTree(ver, is_deleted)`, which requires ClickHouse 23.2 or later.
  - `superset_ro` stays read-only.
- **Shipped files:** the DAG must be shipped in `deploy-bundle.tar.gz` and in the Superset image under `/app/docs/`.

## 5. Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | DefectDojo replaces the old data; the DAG fills the existing `repo_scan_results` (as a view, see §6) | One source and one set of numbers; existing dataset and RLS rules reused. Anything writing to ClickHouse directly must stop. | **Chosen**: the user confirmed everything goes through DefectDojo |
| B | Separate `defectdojo_findings` dataset alongside the old table | Two sets of numbers that disagree; a second dataset must carry every RLS rule (a missed one leaks all rows) | Rejected |
| — | Write-back from Superset (button → DefectDojo API) | Needs custom Superset code or a proxy service, plus a second permission system to keep consistent | Rejected; the user is happy to land in DefectDojo |

Sync strategy (my call): **incremental every 15 minutes plus a full sync
nightly**. Polling the full API every 15 minutes was rejected because of load
on DefectDojo. Webhooks were rejected because DefectDojo 2.40 has no reliable
outbound webhook for status changes, and the network would need inbound
routing to Airflow.

## 6. Design

### 6.1 Data flow

```
DefectDojo 2.40 ──GET /api/v2/findings/?related_fields=true──► Airflow 2.10 DAG
                                                                 │ lookup product_suite → division
                                                                 │ (security.product_suites)
                                                                 ▼
                    ClickHouse  security.defectdojo_findings  (ReplacingMergeTree, 1 live row per finding)
                                         │
                    VIEW security.repo_scan_results = latest, non-deleted rows   ◄── Superset dataset (RLS unchanged)
                                         │
                    Dashboard: table row link  ──►  https://<defectdojo>/finding/<id>  (manager marks false positive)
```

### 6.2 ClickHouse

**New table `security.defectdojo_findings`**, written only by the sync:

| Column | Type | From DefectDojo |
|---|---|---|
| `finding_id` | UInt64 | `id` |
| `division` | LowCardinality(String) | lookup of `product_suite` in `security.product_suites`; `''` if unmapped |
| `product_suite` | LowCardinality(String) | Product Type name, **as written in DefectDojo** |
| `product_id` | UInt64 | Product id (used to detect moved Products) |
| `product` | LowCardinality(String) | Product name |
| `repo` | String | Engagement name |
| `defect_type` | LowCardinality(String) | Test type name (e.g. "Trivy Scan") |
| `title` | String | `title` |
| `severity` | LowCardinality(String) | `severity`, lower-cased (critical/high/medium/low/info) |
| `status` | LowCardinality(String) | derived, see below |
| `active`, `verified`, `false_p`, `is_mitigated`, `risk_accepted`, `out_of_scope` | Bool | same names |
| `cwe` | UInt32 | `cwe` (0 if null) |
| `vulnerability_ids` | Array(String) | `vulnerability_ids[].vulnerability_id` |
| `component_name`, `component_version`, `file_path` | String | same (empty if null) |
| `line` | UInt32 | `line` (0 if null) |
| `found_at` | DateTime | `date` (the date the finding was found) at 00:00 UTC |
| `created_at` | DateTime | `created` |
| `last_status_update` | Nullable(DateTime) | `last_status_update` |
| `mitigated_at` | Nullable(DateTime) | `mitigated` |
| `finding_url` | String | `<DEFECTDOJO_PUBLIC_URL>/finding/<id>`, built by the DAG from the configured base URL and the integer id only |
| `synced_at` | DateTime64(3) | time the sync fetched this row (the version column) |
| `is_deleted` | UInt8 | 1 = tombstone (deleted or now a duplicate in DefectDojo) |

`status` is derived from DefectDojo's flags. The first matching rule wins:

| Order | Condition | `status` |
|---|---|---|
| 1 | `false_p` | `false_positive` |
| 2 | `out_of_scope` | `out_of_scope` |
| 3 | `risk_accepted` | `risk_accepted` |
| 4 | `is_mitigated` | `mitigated` |
| 5 | `active` | `open` |
| 6 | otherwise | `inactive` |

**Engine:**
```sql
ENGINE = ReplacingMergeTree(synced_at, is_deleted)
ORDER BY finding_id
```
- **The key is `finding_id` only. This is a security decision.** If `division` or `product_suite` were in the sort key, a Product moved to another Product Type would leave the old row under the old division, and that division would keep seeing it.
- **ReplacingMergeTree only reduces storage.** Correctness never depends on background merges or on `FINAL`.

**View `security.repo_scan_results`**, the name the Superset dataset and all RLS rules already use:
- It groups by `finding_id`, takes the latest value of every column with `argMax(..., synced_at)`, and drops rows whose latest version has `is_deleted = 1`.
- The exact SQL is left to the builder, but it **must** be a `GROUP BY finding_id` / `argMax` view, not `FINAL`. *(Builder's call, after review.)*

  Why: Superset's RLS `WHERE` is applied outside the view. With `FINAL`, whether ClickHouse filters rows before or after removing duplicates depends on the version and on settings such as `optimize_move_to_prewhere_if_final`, `use_skip_indexes_if_final` and their exact-mode variants. Filtering first would let the old division's stale row through.
- With `GROUP BY`, an outer filter on a non-key column can only become a `HAVING` after grouping. That is correct on every version.
- **Cost:** every chart query aggregates the whole table. The builder measures this at 1M and 5M findings. Superset's result cache absorbs repeated views.
- Because the name is unchanged, **the existing dataset id and every existing RLS rule keep working**. This includes the hand-made rules in prod 4.1.1. Only the dataset's column list must be refreshed.

**Sync user `dd_sync`:**
- `INSERT, SELECT` on `security.defectdojo_findings`.
- `SELECT` on `security.product_suites`.
- Created in `01_schema.sh` from new `.env` variables `CLICKHOUSE_SYNC_USER` / `CLICKHOUSE_SYNC_PASSWORD`.
- `superset_ro` is unchanged.

**`security.product_suites`:**
- Unchanged shape: `(division, product_suite)`.
- `product_suite` must now equal the DefectDojo Product Type name **exactly**.
- Rows are maintained by an admin with SQL. MANUAL_SETUP and AGENTS.md get the snippet.
- **Suite RLS rules** (`product_suite IN (...)`) must use the DefectDojo names too.

**Migration for an existing ClickHouse** (`clickhouse/migrations/001_defectdojo.sql`, idempotent where ClickHouse allows):
1. Create `defectdojo_findings` and the sync user.
2. Rename the old table: `RENAME TABLE security.repo_scan_results TO security.repo_scan_results_legacy`. Keep it; don't drop it.
3. Create the view.

On a fresh install, `01_schema.sh` creates the new layout directly.

### 6.3 The DAG (Airflow 2.10)

**Files:** two DAG modules and a plain-Python sync module. The sync module never imports Airflow, so it can be unit-tested without Airflow.
```
airflow/dags/defectdojo_clickhouse_sync.py   two DAG definitions (thin)
airflow/dags/dd_sync/__init__.py             fetch, transform, write, tombstone (no Airflow imports)
```

**DAGs** (TaskFlow API, `catchup=False`, `max_active_runs=1`):

| DAG | Schedule | Does |
|---|---|---|
| `defectdojo_sync_incremental` | every 15 min | fetches changed findings, writes them |
| `defectdojo_sync_full` | daily 02:00 (configurable) | fetches every finding, writes all, tombstones what is gone |

**Configuration** (Airflow connections and variables; no secrets in code):

| Name | Kind | Content |
|---|---|---|
| `defectdojo_api` | Connection (HTTP) | host = DefectDojo base URL for the API; password = API v2 token of a **service user with global Reader**; extra `{"verify": "/path/ca.pem"}` optional |
| `clickhouse_scans` | Connection (HTTP) | ClickHouse HTTP endpoint (8123/8443), login `dd_sync`, password; extra `verify` optional |
| `defectdojo_public_url` | Variable (optional) | base URL managers use in a browser, if it differs from the API host |

**Incremental run:**
1. `watermark = max(last_status_update) FROM security.defectdojo_findings` minus a 30-minute overlap. If the table is empty, run a full sync instead.
2. Page through `GET /api/v2/findings/?related_fields=true&o=-last_status_update&limit=<page>`.
3. Stop at the first finding older than the watermark.
4. Transform each finding (§6.2). A `duplicate=true` finding becomes a tombstone (`is_deleted=1`).
5. Write each page with `INSERT ... FORMAT JSONEachRow` over HTTP. Re-writing a finding is harmless because the newest `synced_at` wins.
6. **Moves and mapping changes** *(builder's call, after review, so that the "wrong division" anti-goal holds within 15 minutes, not 24 hours)*. Moving a Product or editing `product_suites` does not change `last_status_update`, so the incremental run also checks for them:
   - Fetch `/api/v2/products/` and `/api/v2/product_types/`. These are small: one row per product.
   - Compare each Product's current suite with the `(product_id, product_suite)` pairs in the view, and compare the current `product_suites` mapping with the `division` stored on rows.
   - For every Product whose suite or division changed, re-fetch its findings with `test__engagement__product=<id>` and re-write them.

**Full run:**
1. Record the start time `T0`.
2. Page through every finding, transforming and writing each page as above.
3. **Only if every page succeeded**, compare the ids seen with the live ids in ClickHouse.
4. For ids that weren't seen and whose latest `synced_at < T0`, insert tombstones.
5. **Safety guard:** if the run saw less than 80% of the current live finding count (configurable), write nothing as deleted and fail the task loudly. This prevents a permission or outage problem from wiping the dashboard.
6. The full run also picks up non-status edits, such as severity or title. Moves and mapping changes are already handled by the incremental run (step 6 above); the full run is the backstop for them.

**Unmapped product suites:**
- The row is written with `division = ''`, so only Admin and Sec_Leadership see it (the existing deny-by-default rule).
- The task logs a warning listing each unmapped suite and its finding count. The run still succeeds, because the data is safe and visible to leadership.

**Failure behaviour:**
- HTTP errors are retried 3 times with backoff, then the task fails. Partial pages already written stay; they are correct rows.
- No tombstones are ever written by a failed full run.

### 6.4 Superset

**Dataset `repo_scan_results`:**
- Same name and same id; it now points at the view.
- Refresh its columns. `setup_rbac.py` does this through `fetch_metadata`; in prod it's done by hand with "Sync columns from source".
- `dttm_col` becomes `found_at`.
- Calculated column `finding_link`:
  ```sql
  concat('<a href="', finding_url, '" target="_blank">#', toString(finding_id), '</a>')
  ```
  It is built only from a URL the DAG constructs from config plus an integer, so no scanner text reaches the `href`.

**Dashboard changes**, made by `setup_rbac.py`; the exact chart set is the builder's call within these rules:
- **New table chart, "Findings to review":**
  - Raw mode, filtered to `status = 'open'`.
  - Columns: `finding_link`, `severity`, `title`, `product_suite`, `product`, `repo`, `defect_type`, `found_at`.
  - Sorted by severity then `found_at`. "Render columns in HTML format" on.
- **Native filters:** add **Product** (child of Product suite) and **Defect type**. Status filter values become the new status names.
- **Existing charts:**
  - "Findings by scanner" becomes **"Findings by defect type"**.
  - Time charts use `found_at`.
  - The "Open" big numbers keep `status = 'open'`.
- **New big number, "Marked false positive (last 30 days)",** using `last_status_update`. This gives managers visible proof that their clicks took effect.
- **Unchanged:** roles, RLS rules and dashboard access (`DASHBOARD_RBAC`).

**Known behaviour, documented rather than fixed:** with HTML rendering on, a finding title that contains HTML is shown as sanitised HTML. Scripts and event handlers are removed, but a title could still contain a link. Keep that column; it's accepted because titles come from internal scanners via DefectDojo. Turning HTML rendering off would also kill the review link.

### 6.5 Prod (Superset 4.1.1, set up by hand)

New section in `docs/MANUAL_SETUP.md`, "Switching to DefectDojo data":
1. Run the ClickHouse migration.
2. Add the product suite → division rows.
3. Import the DAG into Airflow, then create the two connections and the service user in DefectDojo.
4. Run the full DAG once.
5. In Superset:
   - Sync the dataset columns and add the calculated column.
   - Set the time column.
   - Edit or replace the charts that used `scanner`, `rule_id` or `scanned_at`.
   - Add the findings table with HTML rendering.
6. Run the Step 8 tests again.

RLS rules are not touched.

### 6.6 Phase 1: Docker demo with mock DefectDojo (builder's call within the user's "docker image + mock data")

**No new images.** Both new services run on the existing, already-scanned
`superset-clickhouse` image. Its venv has `requests`, and the scripts are
standard library plus `requests`. This means the demo also works inside the
air gap from the current release bundle.

| Compose service | Command | Purpose |
|---|---|---|
| `defectdojo-mock` (port 8080) | `python /app/docs/airflow/mock_defectdojo/server.py` | Serves the DefectDojo 2.40 API shape (see below) |
| `dd-sync` (one-shot, `make sync` / `make sync-full`) | `python -m dd_sync incremental\|full` | Runs the same `dd_sync` code the Airflow DAG calls, with connection settings from `.env` instead of Airflow connections |

**What `defectdojo-mock` serves:**
- `GET /api/v2/findings/` (`related_fields`, `limit/offset`, `o=-last_status_update`, `test__engagement__product`, token check), `/api/v2/products/` and `/api/v2/product_types/`.
- Response shapes copied from DefectDojo 2.40.
- `/finding/<id>`: a plain page showing the finding, with **"Mark false positive"** (requires a note) and **"Reopen"** buttons. This is what the dashboard link opens, so the whole manager click flow can be shown.

**Mock data:**
- About 5,000 findings, generated from a fixed seed so every run is the same.
- Product Types are the 12 existing suites (`gateway` … `ml-platform`), 2–4 Products each, 1–3 Engagements (repos) each.
- Test types: Trivy, Semgrep, Gitleaks, Checkov, Dependency-Check.
- A mix of statuses and duplicates.
- One Product Type, `legacy-tools`, is deliberately **not mapped** to a division.
- `02_seed.sql` keeps only the `product_suites` mapping rows. It no longer inserts findings.

**Real Airflow:**
- `docker-compose.airflow.yml` (opt-in, `make airflow-demo`) runs `apache/airflow:2.10.x` standalone, with `airflow/dags` mounted and the two connections pre-set to the mock and ClickHouse. This shows the actual DAG working on a laptop.
- It is development only. It is not in the release bundle and not scanned, because it is not shipped.
- CI uses it to parse the DAG and run one incremental task.

**Demo script** (README):
1. `make up rbac sync-full verify`.
2. Log in as `payments_manager`, a new demo user with `Div_Payments`.
3. Open "Findings to review" and click a link. The mock DefectDojo page opens.
4. Mark the finding false positive.
5. Run `make sync` (or wait for the Airflow schedule). The open count drops by one and "Marked false positive (last 30 days)" goes up.

## 7. Testing

- **Unit (pytest, no Airflow):**
  - Field mapping and status precedence.
  - Duplicate becomes a tombstone.
  - Division lookup, including unmapped suites.
  - URL building.
  - Incremental stop condition.
  - The full-sync guard.
  - Fixtures are real DefectDojo 2.40 `findings` JSON pages, including `related_fields`.
- **Fake DefectDojo API** (`tests/fake_defectdojo.py`, standard-library HTTP server):
  - Serves the fixtures with `limit/offset`, `o=-last_status_update` and token check.
  - Has a control endpoint to flip a finding to false positive, delete one, or move a Product to another Product Type.
- **End to end in CI**, with the stack plus the fake API:
  1. Full sync, then `make verify`. RLS passes, using `expect_where` as today.
  2. Flip a finding to false positive, then run an incremental sync. Status changes, and the view's count for that finding is still 1.
  3. Move a Product to another suite, then run an **incremental** sync. The finding is visible **only** under the new division. This is the regression test for the anti-goal: query as the old division's user both through Superset and directly against the view with a `division = '<old>'` filter, with `optimize_move_to_prewhere_if_final` and `use_skip_indexes_if_final` set to 1. Run it on the prod ClickHouse version as well as 25.8.
  3b. Change a row in `security.product_suites`, then run an incremental sync. Rows move to the new division.
  4. Delete a finding, then run a full sync. It disappears.
  5. Have the API return only 50% of findings. The full sync fails and nothing is tombstoned.
  6. `python -c "import ..."` of the DAG file inside `apache/airflow:2.10.x` checks it parses under the real version. That image is CI-only, never shipped.
- **One-off manual validation,** recorded in the PR:
  - Real DefectDojo 2.40 and Airflow 2.10 in local Docker (not shipped).
  - Import a sample scan, mark a false positive in the UI, and watch it reach the dashboard.
- `make scan` still passes; no shipped image changes except the docs copy.

## 8. Files touched

- **New:**
  - `airflow/dags/defectdojo_clickhouse_sync.py`
  - `airflow/dags/dd_sync/__init__.py`
  - `clickhouse/migrations/001_defectdojo.sql`
  - `tests/` (unit tests, fixtures, fake API)
  - `airflow/mock_defectdojo/server.py` + mock data generator (the fake API from §7 *is* this mock)
  - `airflow/dd_sync/__main__.py` (CLI runner)
  - `docker-compose.airflow.yml` (dev-only Airflow 2.10)
- **Changed:**
  - `clickhouse/initdb/01_schema.sh`: new table, view, sync user.
  - `clickhouse/initdb/02_seed.sql`: synthetic data in the new shape, with suites named like DefectDojo Product Types.
  - `superset/rbac.yaml`: `dttm_col`; suite role values.
  - `superset/setup_rbac.py`: calculated column, charts, filters.
  - `superset/verify_rls.py`: only if column names it uses change.
  - `.env.example`, `docker-compose.yml`: sync user env, `defectdojo-mock` and `dd-sync` services.
  - `Makefile`: `sync`, `sync-full`, `sync-test`, `airflow-demo` targets.
  - `superset/rbac.yaml`: demo user `payments_manager`.
  - `.github/workflows/ci.yml`: unit tests and the e2e steps above.
  - `.github/workflows/release.yml`: add `airflow` to the bundle tar.
  - `docker/superset/Dockerfile`: copy `airflow/` to `/app/docs/`.
  - `AGENTS.md`: §3 layout, a new §5 "DefectDojo sync" replacing "Connect real scanner data", §4.4 invariant "the dataset is the view; the table key stays `finding_id`", and §9 troubleshooting.
  - `README.md`, `docs/MANUAL_SETUP.md`.

## 9. Left to the builder

- Page size, after checking the DefectDojo 2.40 maximum page size setting.
- Retry and backoff numbers.
- The exact chart layout.
- Skip-index granularity.
- Test fixture contents.
- Whether to log via Airflow task logs only or also write a small `security.sync_runs` table. Optional.

## 10. Deferred until prod cutover (user chose Docker + mock data for now)

These came out of review. Each must be answered before running §6.5 on prod:

1. **Prod ClickHouse version and topology.** The design needs 23.2 or newer and a single server. A cluster needs `ON CLUSTER` DDL, Replicated tables, a Distributed table sharded by `finding_id`, and a redesigned view.
2. **Existing prod data in `repo_scan_results`, and whatever writes it today.** Decide whether it gets back-filled into DefectDojo, dropped from the dashboard (kept as `_legacy`), or kept visible through a second dataset that carries every RLS rule. Writers must be repointed to DefectDojo **before** the rename, or their inserts fail.
3. **Whether DefectDojo Product Type names equal current prod `product_suite` values.** If not, `product_suites` and the suite RLS clauses must change in the same window as the switch. Otherwise division users see an empty dashboard: fail-closed, but an outage.
4. Whether the corporate Airflow allows a DAG folder with a sub-package (`dd_sync/`). If not, the module goes next to the DAG file.
