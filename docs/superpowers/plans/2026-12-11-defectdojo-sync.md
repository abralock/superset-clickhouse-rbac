# DefectDojo → ClickHouse Sync Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sync DefectDojo 2.40 findings into ClickHouse every 15 minutes (plus a nightly full sync), show them on the existing division-RLS Superset dashboard with a link to each finding in DefectDojo, and demo it all in Docker with a real DefectDojo 2.40.3 seeded with mock data.

**Architecture:** A plain-Python package `dd_sync` (no Airflow imports) fetches findings from the DefectDojo API and writes versioned rows into a `ReplacingMergeTree` table keyed by `finding_id`. A `GROUP BY finding_id`/`argMax` view keeps the old name `security.repo_scan_results`, so the Superset dataset and every RLS rule are unchanged. A thin Airflow 2.10 DAG file and a CLI (`python -m dd_sync`) both call the same package.

**Tech Stack:**
- Python 3.8+ (stdlib + `requests` only)
- Airflow 2.10.5
- DefectDojo 2.40.3 (official images)
- ClickHouse 25.8 (HTTP interface)
- Superset 6.1.0 (`setup_rbac.py`)
- pytest, Docker Compose

**Spec:** `docs/superpowers/specs/2026-12-11-defectdojo-sync-design.md`

## Global Constraints

- **Runtime code** (`airflow/dags/**`) uses only the standard library and `requests`, and must run on **Python 3.8**:
  - Add `from __future__ import annotations`.
  - Don't use `match`, `str.removeprefix` or `zoneinfo`.
  - `datetime.fromisoformat` can't parse `Z`: replace it with `+00:00` first.
- **No new shipped images.** `dd-sync` and `dd-seed` run on the existing `superset-clickhouse` image. DefectDojo and Airflow images are dev/CI only and must not appear in `make scan`, `make save` or the release image list.
- **DefectDojo images:**
  - `defectdojo/defectdojo-django:2.40.3` and `defectdojo/defectdojo-nginx:2.40.3`.
  - Postgres `postgres:17.0-alpine` and Redis `redis:7.2.5-alpine`, for DefectDojo only.
- **Airflow image:** `apache/airflow:2.10.5`.
- **ClickHouse table `security.defectdojo_findings`:**
  - `ENGINE = ReplacingMergeTree(synced_at, is_deleted) ORDER BY finding_id`. The sort key is `finding_id` **only**.
  - Columns exactly as in spec §6.2, with `DateTime('UTC')` / `DateTime64(3, 'UTC')`.
- **View `security.repo_scan_results`:** must be `GROUP BY finding_id` + `argMax(col, synced_at)`, excluding groups whose latest `is_deleted = 1`. **Never `FINAL`.**
- **Status precedence** (first match wins):
  1. `false_p` → `false_positive`
  2. `out_of_scope` → `out_of_scope`
  3. `risk_accepted` → `risk_accepted`
  4. `is_mitigated` → `mitigated`
  5. `active` → `open`
  6. otherwise → `inactive`
- **Duplicates:** a DefectDojo finding with `duplicate=true` is written with `is_deleted=1`.
- **Finding link:**
  - `finding_url` = `<public base without trailing slash>/finding/<id>`, built from config and the integer id only.
  - Superset calculated column `finding_link` = `concat('<a href="', finding_url, '" target="_blank">#', toString(finding_id), '</a>')`.
- **Sync timing:**
  - Incremental overlap: **30 minutes**.
  - Incremental schedule: every **15 minutes**.
  - Full schedule: daily **02:00**.
  - Both DAGs use `catchup=False` and `max_active_runs=1`.
- **Full-sync guard:** if `seen_non_duplicate < 0.8 × live_count_at_start`, raise `GuardError` and write **no** tombstones. Tombstones are written only after every page succeeded, and only for ids whose latest `synced_at < T0`.
- **HTTP retries:** 3, with exponential backoff, on 429/500/502/503/504 and connection errors. Page size **500**: DefectDojo uses `LimitOffsetPagination` with no `max_limit`.
- **ClickHouse users:**
  - `dd_sync` gets `INSERT, SELECT ON security.defectdojo_findings` and `SELECT ON security.product_suites`.
  - `superset_ro` is unchanged.
- **Unmapped suite:** `division = ''`, plus a warning naming the suite and its count. The run still succeeds.
- **Commits** use the GitHub noreply address already in local git config, and end with the session's `Co-Authored-By` / `Claude-Session` trailer lines. Never commit `.env`.

## Review Focus

1. **`last_status_update` is null.** Postgres sorts NULLs **first** under `-last_status_update`. The incremental sync must write null-timestamp findings and keep paging; it must not stop or crash on them. *(Task 5: `test_incremental_null_timestamps_do_not_stop_paging`)*
2. **Suite name differs only in case or whitespace** (`Gateway`, `gateway `). It must **not** be mapped. It stays unmapped (fail-closed) and is reported in the warning. *(Task 2: `test_division_lookup_is_exact`)*
3. **Hostile or odd finding text:** quotes, `<script>`, newlines, emoji or backslashes in `title` or `file_path`. It must round-trip through `JSONEachRow` byte-for-byte, and must never affect `finding_url`. *(Task 4: `test_insert_roundtrip_hostile_text`; Task 2: `test_url_only_from_id`)*
4. **DefectDojo returns zero findings** while ClickHouse has live rows (wrong token scope, wiped instance). The guard fires and nothing is tombstoned. An empty DefectDojo with an empty table must succeed with no error. *(Task 5: `test_full_guard_zero_results`, `test_full_empty_everywhere_ok`)*
5. **401/403/5xx mid-paging.** The task fails, pages already written stay, and no tombstones are written. *(Task 5: `test_full_error_midway_no_tombstones`)*
6. **Vacuous RLS pass on an empty table.** `verify_rls.py` must fail when `security_lead` sees 0 rows. *(Task 8: `make verify` before any sync must FAIL)*

## File Structure

```
airflow/dags/defectdojo_clickhouse_sync.py   two DAGs; builds Settings from Airflow connections
airflow/dags/dd_sync/__init__.py             public re-exports
airflow/dags/dd_sync/config.py               Settings (+ from_env)
airflow/dags/dd_sync/transform.py            derive_status, to_row, tombstone_row, parse_ts
airflow/dags/dd_sync/http.py                 make_session (retries, verify)
airflow/dags/dd_sync/defectdojo.py           DefectDojoClient
airflow/dags/dd_sync/clickhouse.py           ClickHouseClient, FindingStore
airflow/dags/dd_sync/sync.py                 run_incremental, run_full, SyncResult, GuardError, Store protocol
airflow/dags/dd_sync/__main__.py             CLI: python -m dd_sync incremental|full
clickhouse/migrations/001_defectdojo.sh      idempotent DDL: table, view, sync user, legacy rename
clickhouse/initdb/01_schema.sh               (modify) calls the migration on fresh volumes
clickhouse/initdb/02_seed.sql                (modify) product_suites mapping rows only
defectdojo/seed.py                           mock data + users via the DefectDojo API
docker-compose.defectdojo.yml                dev-only DefectDojo 2.40.3
docker-compose.airflow.yml                   dev-only Airflow 2.10.5
tests/unit/                                  offline tests (fake DefectDojo server, FakeStore)
tests/integration/                           tests against the running stack
tests/fixtures/                              DefectDojo 2.40 JSON pages
```

---

### Task 1: ClickHouse schema, view and migration

**Files:**
- Create: `clickhouse/migrations/001_defectdojo.sh` (executable)
- Modify: `clickhouse/initdb/01_schema.sh`: remove the old `repo_scan_results` table DDL and call the migration.
- Modify: `clickhouse/initdb/02_seed.sql`: keep only the 12 `product_suites` rows, with no findings insert. Add a comment saying `legacy-tools` is intentionally absent.
- Modify: `docker-compose.yml`:
  - Mount `./clickhouse/migrations:/opt/repo-scan/migrations:ro` into `clickhouse`.
  - Pass `CLICKHOUSE_SYNC_USER/PASSWORD` to it.
- Modify: `.env.example`: add `CLICKHOUSE_SYNC_USER=dd_sync` and `CLICKHOUSE_SYNC_PASSWORD=dd_sync_dev`.
- Modify: `Makefile`:
  - `migrate` target: `$(COMPOSE) exec -T clickhouse /opt/repo-scan/migrations/001_defectdojo.sh`
  - `TESTPY` variable and `test-integration` target:
    ```
    docker run --rm --network repo-scan-dashboard_default --env-file .env -e PYTHONPATH=/src/airflow/dags -v $(CURDIR):/src -w /src python:3.12-slim sh -c "pip install -q pytest requests && pytest -q tests/integration $(T)"
    ```
- Test: `tests/integration/test_clickhouse_view.py`

**Interfaces:**
- Produces:
  - Table `security.defectdojo_findings` (spec §6.2 columns, plus `product_id UInt64`).
  - View `security.repo_scan_results`, exposing every table column except `synced_at` and `is_deleted`.
  - ClickHouse user `dd_sync`.
  - The migration script reads `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD`, `CLICKHOUSE_SYNC_USER`, `CLICKHOUSE_SYNC_PASSWORD` and optional `CLICKHOUSE_HOST` (default `localhost`).
  - The migration renames an existing **table** named `repo_scan_results` (check `system.tables.engine != 'View'`) to `repo_scan_results_legacy`. It is a no-op when that is already done.
  - Test helper `tests/integration/ch.py`: `ch_query(sql: str, user: str = admin) -> list[dict]` and `ch_insert(table: str, rows: list[dict]) -> None`, both over HTTP to `http://clickhouse:8123` using `.env` credentials.

- [ ] **Step 1: Write the failing tests** in `tests/integration/test_clickhouse_view.py`. Each test uses its own `finding_id` range (≥ 9_000_000) and deletes those rows in teardown (`ALTER TABLE ... DELETE WHERE finding_id >= 9000000 SETTINGS mutations_sync=2`):
  - `test_latest_version_wins`: insert id 9000001 twice (`synced_at` t1 `status='open'`, t2 `status='false_positive'`). Assert the view returns exactly 1 row with `status == 'false_positive'`.
  - `test_tombstone_hides_row`: insert a full row then a tombstone `{finding_id, synced_at:t2, is_deleted:1}`. Assert 0 rows in the view.
  - `test_moved_finding_never_visible_to_old_division`: insert `(division='payments', product_suite='gateway')` at t1, then `(division='retail', product_suite='storefront')` at t2. Run `SELECT count() FROM security.repo_scan_results WHERE division='payments' AND finding_id=9000003 SETTINGS optimize_move_to_prewhere_if_final=1, use_skip_indexes_if_final=1` and assert **0**. The same with `retail` returns 1.
  - `test_superset_ro_can_read_view_not_write`: SELECT from the view as `superset_ro` succeeds; INSERT into the table as `superset_ro` fails with `READONLY`/`ACCESS_DENIED`.
  - `test_dd_sync_grants`: as `dd_sync`, INSERT into `defectdojo_findings` and SELECT from `product_suites` succeed; `SELECT` from `system.users` fails.
  - `test_schema_layout`: `system.tables` for database `security` contains `defectdojo_findings` (`ReplacingMergeTree`), `repo_scan_results` (`View`) and `product_suites`, and nothing else except an optional `repo_scan_results_legacy`. Step 4 runs `make migrate` twice before this test, which is how idempotency is checked.

- [ ] **Step 2: Run them to verify they fail.**
  Run: `make reset up && make test-integration T=tests/integration/test_clickhouse_view.py`
  Expected: FAIL (`UNKNOWN_TABLE defectdojo_findings`).

- [ ] **Step 3: Write `001_defectdojo.sh` and update `01_schema.sh` / `02_seed.sql` / compose / `.env.example` / `Makefile`** as listed in Files.

- [ ] **Step 4: Verify.**
  Run: `cp .env.example .env && make reset up migrate migrate && make test-integration T=tests/integration/test_clickhouse_view.py`
  Expected: 6 passed.

- [ ] **Step 5: Verify the upgrade path from the old layout.**
  1. `git stash` the change.
  2. Run `make reset up` on the old schema.
  3. `git stash pop`.
  4. Run `docker compose up -d clickhouse && make migrate`.

  Expected: `SELECT name, engine FROM system.tables WHERE database='security'` lists `repo_scan_results_legacy MergeTree` and `repo_scan_results View`.

- [ ] **Step 6: Commit** `feat(clickhouse): defectdojo_findings table, argMax view, dd_sync user, migration`

---

### Task 2: `dd_sync` config and transform (pure functions)

**Files:**
- Create: `airflow/dags/dd_sync/__init__.py`, `config.py`, `transform.py`
- Create: `tests/unit/test_transform.py`, `tests/unit/conftest.py` (adds `airflow/dags` to `sys.path`)
- Create: `tests/fixtures/finding_open.json`: one finding object in the DefectDojo 2.40 shape, including `related_fields.test.{test_type.name, engagement.{id,name, product.{id,name, prod_type.{id,name}}}}`, `vulnerability_ids:[{"vulnerability_id":"CVE-2024-1"}]`, `date`, `created`, `last_status_update`, `mitigated: null`.
- Modify: `Makefile`, new target `test-unit`:
  ```
  docker run --rm -v $(CURDIR):/src -w /src python:3.8-slim-bookworm sh -c "pip install -q 'pytest<9' requests && pytest -q tests/unit"
  ```

**Interfaces:**
- Produces:
  - `Settings` (dataclass, `config.py`). Fields:
    - `dd_api_url: str`, `dd_token: str | None`, `dd_user: str | None`, `dd_password: str | None`, `dd_public_url: str`
    - `ch_url: str`, `ch_user: str`, `ch_password: str`
    - `dd_verify: bool | str = True`, `ch_verify: bool | str = True`
    - `page_size: int = 500`, `overlap_minutes: int = 30`, `guard_ratio: float = 0.8`
  - `Settings.from_env(env: Mapping[str, str]) -> Settings`, reading these variables:
    - `DD_API_URL`, `DD_API_TOKEN`, `DD_SYNC_USER`, `DD_SYNC_PASSWORD`
    - `DD_PUBLIC_URL` (defaults to `DD_API_URL`)
    - `CLICKHOUSE_SYNC_URL` (default `http://{CLICKHOUSE_HOST}:{CLICKHOUSE_PORT}`), `CLICKHOUSE_SYNC_USER`, `CLICKHOUSE_SYNC_PASSWORD`
    - `DD_VERIFY` / `CLICKHOUSE_VERIFY`: `"true"`/`"false"`/a CA path
    - `DD_SYNC_GUARD_RATIO`
  - `parse_ts(value: str | None) -> datetime | None`: aware UTC; accepts `Z`, offsets and microseconds.
  - `derive_status(f: dict) -> str`
  - `to_row(f: dict, division_map: dict[str, str], public_url: str, synced_at: datetime) -> dict`: returns ClickHouse-ready values:
    - Datetimes as `'YYYY-MM-DD HH:MM:SS'`, and `synced_at` with `.mmm`.
    - Bools as `0`/`1`, nulls → `''`/`0`, `found_at` = `date` at 00:00:00.
  - `tombstone_row(finding_id: int, synced_at: datetime) -> dict`: returns `{"finding_id", "synced_at", "is_deleted": 1}`.

- [ ] **Step 1: Write the failing tests:**
  - `test_status_precedence`: parametrized over the 6 rules. Include `false_p` + `is_mitigated` + `active=False` → `false_positive`, and `risk_accepted` + `is_mitigated` → `risk_accepted`.
  - `test_to_row_maps_hierarchy`: from `finding_open.json`, assert:
    - `product_suite == prod_type.name`, `product == product.name`, `product_id == product.id`, `repo == engagement.name`
    - `defect_type == test_type.name`, `severity == 'high'` (from `"High"`)
    - `vulnerability_ids == ['CVE-2024-1']`, `is_deleted == 0`, `status == 'open'`
  - `test_duplicate_becomes_tombstone_row`: `duplicate: true` → `is_deleted == 1`.
  - `test_division_lookup_is_exact`: map `{'gateway': 'payments'}`. Suite `gateway` → `payments`; suites `Gateway` and `gateway ` → `''`.
  - `test_url_only_from_id`: with `public_url='http://dd.local:8080/'` and title `'"><script>'`, `finding_url == 'http://dd.local:8080/finding/42'`.
  - `test_parse_ts_variants`: `'2026-12-11T05:30:12.123456Z'`, `'2026-12-11T13:30:12+08:00'` and `None` give the same UTC instant twice, then `None`.
  - `test_nulls_become_defaults`: `cwe=None`, `line=None`, `file_path=None` and `mitigated=None` → `0`, `0`, `''`, `None`.
  - `test_settings_from_env`: requires either a token or user+password (`ValueError` otherwise); `DD_PUBLIC_URL` defaults to `DD_API_URL`; `DD_VERIFY=/ca.pem` is kept as a path.

- [ ] **Step 2: Run** `make test-unit`. Expected: FAIL (`ModuleNotFoundError: dd_sync`).
- [ ] **Step 3: Implement** `config.py` and `transform.py` with the signatures above.
- [ ] **Step 4: Run** `make test-unit`. Expected: all pass on Python 3.8.
- [ ] **Step 5: Commit** `feat(dd_sync): settings and finding transform`

---

### Task 3: DefectDojo client

**Files:**
- Create: `airflow/dags/dd_sync/http.py`, `airflow/dags/dd_sync/defectdojo.py`
- Create: `tests/unit/fake_defectdojo.py`: a stdlib `http.server` running in a thread, with a pytest fixture `fake_dd` that exposes `.url`, `.findings` (a mutable list), `.products`, `.product_types`, `.fail_after_pages: int | None`, `.status_on_fail: int` and `.requests` (a log). It serves:
  - `GET /api/v2/findings/`: supports `limit`, `offset`, `o` (`id` or `-last_status_update`, NULLs first), `test__engagement__product` and `related_fields`.
  - `GET /api/v2/products/` and `GET /api/v2/product_types/`, paginated.
  - `POST /api/v2/api-token-auth/`.
  - Every response uses the `{"count", "next", "previous", "results"}` envelope, and the server checks `Authorization: Token <t>`.
- Create: `tests/unit/test_defectdojo_client.py`

**Interfaces:**
- Consumes: `Settings` (Task 2).
- Produces:
  - `make_session(verify: bool | str, retries: int = 3) -> requests.Session`: a urllib3 `Retry` mounted on http and https.
  - `DefectDojoClient(base_url: str, token: str, session: requests.Session, page_size: int = 500)`
    - `.iter_finding_pages(ordering: str, product_id: int | None = None) -> Iterator[list[dict]]`: always sends `related_fields=true`.
    - `.products() -> dict[int, tuple[str, int]]`: product id → (name, prod_type id).
    - `.product_types() -> dict[int, str]`
  - `DefectDojoClient.from_settings(s: Settings) -> DefectDojoClient`: uses `s.dd_token`, otherwise `POST /api/v2/api-token-auth/` with user/password.

- [ ] **Step 1: Write the failing tests:**
  - `test_pages_until_next_is_null`: 1,203 findings with `page_size=500` gives 3 pages of 500/500/203, and every request has `related_fields=true`.
  - `test_token_header`: the fake server sees `Authorization: Token abc`.
  - `test_login_with_password`: with no token, it calls `api-token-auth` once.
  - `test_retry_then_raise`: `fail_after_pages=0, status_on_fail=503` means 4 attempts, then `requests.HTTPError`.
  - `test_401_not_retried`: `status_on_fail=401` raises after 1 attempt.
  - `test_product_filter_param`: `product_id=7` sends `test__engagement__product=7`.
- [ ] **Step 2: Run** `make test-unit`. Expected: new tests FAIL.
- [ ] **Step 3: Implement** `http.py` and `defectdojo.py`. Follow `next` URLs as given; don't rebuild offsets.
- [ ] **Step 4: Run** `make test-unit`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(dd_sync): DefectDojo API client with paging and retries`

---

### Task 4: ClickHouse client and FindingStore

**Files:**
- Create: `airflow/dags/dd_sync/clickhouse.py`
- Create: `tests/integration/test_store.py`

**Interfaces:**
- Consumes: `make_session` (Task 3), `to_row` / `tombstone_row` (Task 2), the table and view (Task 1).
- Produces:
  - `ClickHouseClient(url: str, user: str, password: str, session)`
    - `.query(sql: str, params: dict | None = None) -> list[dict]`: sends `FORMAT JSONEachRow`, and passes params as ClickHouse `param_<name>` query-string values.
    - `.insert(table: str, rows: list[dict]) -> None`: `INSERT INTO <table> FORMAT JSONEachRow`, a no-op when `rows` is empty.
    - Auth headers: `X-ClickHouse-User` / `X-ClickHouse-Key`.
  - `FindingStore(ch: ClickHouseClient)`. All reads use the base table with `argMax`, never the view and never `FINAL`.
    - `.division_map() -> dict[str, str]`: product_suite → division.
    - `.max_last_status_update() -> datetime | None`
    - `.live_count() -> int`
    - `.live_product_state() -> dict[int, set[tuple[str, str]]]`: product_id → {(product_suite, division)} over live rows.
    - `.live_ids_synced_before(t0: datetime) -> set[int]`
    - `.write(rows: list[dict]) -> None`

- [ ] **Step 1: Write the failing tests.** Use ids ≥ 9_100_000 with teardown as in Task 1, connecting as `dd_sync`:
  - `test_insert_roundtrip_hostile_text`: title `'a"b\\c\n<script>alert(1)</script> 😀'` and file_path `"x'y"` read back from the view byte-identical.
  - `test_max_last_status_update`: after inserting a row with `last_status_update = 2099-01-01 00:00:00`, the result equals that instant as a UTC-aware datetime. Use a far-future value so seeded data can't exceed it.
  - `test_live_product_state_ignores_tombstoned`
  - `test_live_ids_synced_before`: a row synced at T0−1s is included; one synced at T0+1s is not.
  - `test_division_map_reads_seed`: contains `('gateway','payments')`, and `'legacy-tools'` is absent.
- [ ] **Step 2: Run** `make test-integration T=tests/integration/test_store.py`. Expected: FAIL (import error).
- [ ] **Step 3: Implement** `clickhouse.py`.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `feat(dd_sync): ClickHouse HTTP client and FindingStore`

---

### Task 5: Sync orchestration (incremental, full, moves, guard)

**Files:**
- Create: `airflow/dags/dd_sync/sync.py`
- Create: `tests/unit/fake_store.py`: `FakeStore`, an in-memory implementation of `Store` that keeps every written row and computes `argMax` semantics in Python. Its constructor is `FakeStore(division_map: dict[str, str])`, and `.division_map_data` is mutable so tests can change the mapping.
- Create: `tests/unit/test_sync.py`

**Interfaces:**
- Consumes: `DefectDojoClient` (Task 3), `FindingStore` (Task 4), `to_row` / `tombstone_row` (Task 2).
- Produces:
  - `class Store(Protocol)`: the six `FindingStore` methods above.
  - `class GuardError(RuntimeError)`
  - `@dataclass SyncResult(mode: str, fetched: int, written: int, tombstoned: int, unmapped: dict[str, int], resynced_products: list[int])`
  - `run_incremental(s: Settings, dd: DefectDojoClient, store: Store, now: datetime) -> SyncResult`
  - `run_full(s: Settings, dd: DefectDojoClient, store: Store, now: datetime) -> SyncResult`
  - The module logger is `logging.getLogger("dd_sync")`. Unmapped suites are logged at WARNING as `unmapped product suites: {'legacy-tools': 37}`.

Algorithm decisions the tests pin:

**Incremental:**
1. Load the `division_map` once per run.
2. If `max_last_status_update()` is `None`, call `run_full` and return its result with `mode="incremental->full"`.
3. Otherwise set `since = max - overlap` and page with `ordering="-last_status_update"`:
   - Write every finding whose timestamp is null or `>= since`.
   - Stop after the first page containing a non-null timestamp `< since`.
4. **Moves:** for each `pid` in `live_product_state()`, compute `expected = {(ptypes[products[pid][1]], division_map.get(that, ''))}`.
   - If the stored state differs, re-page with `product_id=pid` and `ordering="id"`, write the findings, and add `pid` to `resynced_products`.
   - Products missing from DefectDojo are skipped; the full sync handles them.

**Full:**
1. Record `T0 = now` and `live_at_start = live_count()`.
2. Page with `ordering="id"`, writing each page.
3. `seen_non_dup` = the ids where `duplicate` is false.
4. Then:
   - If `live_at_start > 0` and `len(seen_non_dup) < guard_ratio * live_at_start`, raise `GuardError` with both numbers.
   - Otherwise tombstone `live_ids_synced_before(T0) - seen_all`.

- [ ] **Step 1: Write the failing tests**, using `fake_dd` and `FakeStore`:
  - `test_incremental_writes_only_changes`: 3 findings older than the watermark minus 30 minutes and 2 newer. Only the 2 newer are written, and pages after the stop are never requested (check `fake_dd.requests`).
  - `test_incremental_null_timestamps_do_not_stop_paging`: 2 null-timestamp findings sort first, followed by 600 new ones. All 602 are written.
  - `test_incremental_empty_store_runs_full`
  - `test_false_positive_flip_updates_status`: full sync, set `false_p=True` and bump `last_status_update`, then incremental. The FakeStore view shows `false_positive` with one row per id.
  - `test_moved_product_resynced`: full sync, move product 7's prod_type from `gateway` to `storefront` in the fake, then incremental. `resynced_products == [7]`, and the view has no row with `product_id=7` and `division='payments'`.
  - `test_mapping_change_resyncs`: change the store's `division_map` for `billing`, then incremental. Product rows now carry the new division.
  - `test_unmapped_reported`: findings in `legacy-tools` get `division ''`, `result.unmapped == {'legacy-tools': n}`, and a WARNING is logged.
  - `test_full_tombstones_deleted`: full sync, remove 1 finding from the fake, full sync again. `tombstoned == 1` and the id is absent from the view.
  - `test_full_guard_zero_results`: 100 live rows and the fake returns 0. `GuardError` is raised and the store has no tombstone rows.
  - `test_full_guard_threshold`: 100 live and the fake returns 79 → `GuardError`; 80 → OK.
  - `test_full_empty_everywhere_ok`: `SyncResult(fetched=0, tombstoned=0)` with no error.
  - `test_full_error_midway_no_tombstones`: `fail_after_pages=1, status_on_fail=500`. An `HTTPError` propagates, page 1 rows are in the store, and there are 0 tombstones.
  - `test_duplicate_flagged_later_is_hidden`: an existing live finding becomes `duplicate=True`, then incremental. It is absent from the view.
- [ ] **Step 2: Run** `make test-unit`. Expected: new tests FAIL.
- [ ] **Step 3: Implement** `sync.py`.
- [ ] **Step 4: Run** `make test-unit`. Expected: all PASS.
- [ ] **Step 5: Commit** `feat(dd_sync): incremental/full sync with move detection and full-sync guard`

---

### Task 6: CLI runner and `dd-sync` compose service

**Files:**
- Create: `airflow/dags/dd_sync/__main__.py`
- Modify: `docker-compose.yml`. Add service `dd-sync`:
  - Image and env_file from `*superset`, with `profiles: ["sync"]`.
  - Volumes: `./airflow/dags:/opt/dd/dags:ro`. Environment: `PYTHONPATH=/opt/dd/dags`.
  - `entrypoint: ["/app/.venv/bin/python", "-m", "dd_sync"]`, `depends_on: clickhouse healthy`.
- Modify: `.env.example`. Add:
  - `DD_API_URL=http://defectdojo-nginx:8080`, `DD_PUBLIC_URL=http://localhost:8080`, `DD_API_TOKEN=`
  - `DD_SYNC_USER=dd_sync`, `DD_SYNC_PASSWORD=SyncPassw0rd!2026`, `DD_VERIFY=true`
- Modify: `Makefile`: `sync` → `$(COMPOSE) run --rm dd-sync incremental`; `sync-full` → `... full`.
- Test: `tests/unit/test_cli.py`

**Interfaces:**
- Consumes: `Settings.from_env`, `DefectDojoClient.from_settings`, `FindingStore`, `run_incremental`, `run_full`.
- Produces: `main(argv: list[str] | None = None, env: Mapping | None = None) -> int`.
  - Prints the `SyncResult` as one JSON line to stdout.
  - Returns 0 on success, 2 on `GuardError` (message to stderr), and 1 on any other exception (traceback to stderr).

- [ ] **Step 1: Write failing tests.**
  - `test_cli_incremental_json_line`: `fake_dd`, plus a monkeypatched `FindingStore` → `FakeStore` that starts empty. Exit 0, and stdout parses as JSON with `mode == "incremental->full"`.
  - `test_cli_guard_exit_2`
  - `test_cli_bad_mode_exit_usage`: argparse exits with code 2 for `foo`.
- [ ] **Step 2: Run** `make test-unit`. Expected: FAIL.
- [ ] **Step 3: Implement** `__main__.py` and the compose, `.env.example` and Makefile changes.
- [ ] **Step 4: Run** `make test-unit`. Expected: PASS. Run `docker compose --profile sync config -q`. Expected: no output (valid).
- [ ] **Step 5: Commit** `feat(dd_sync): CLI runner and dd-sync compose service`

---

### Task 7: DefectDojo 2.40.3 stack and seed script

**Files:**
- Create: `docker-compose.defectdojo.yml`. Its services are merged into the main project with `-f docker-compose.yml -f docker-compose.defectdojo.yml`, and every one carries `profiles: ["defectdojo"]`:
  - `dd-postgres` (`postgres:17.0-alpine`) and `dd-redis` (`redis:7.2.5-alpine`).
  - `dd-uwsgi`, `dd-celerybeat`, `dd-celeryworker` and `dd-initializer`, all on `defectdojo/defectdojo-django:2.40.3`. Entrypoints match upstream 2.40.3 compose (`/wait-for-it.sh dd-postgres:5432 -t 30 -- /entrypoint-*.sh`). Drop the upstream `extra_settings` bind mount.
  - `defectdojo-nginx` (`defectdojo/defectdojo-nginx:2.40.3`, `DD_UWSGI_HOST=dd-uwsgi`, `DD_UWSGI_PORT=3031`), published on `127.0.0.1:${DD_PORT:-8080}:8080`.
  - Environment from `.env`: `DD_DATABASE_URL=postgresql://defectdojo:${DD_DB_PASSWORD}@dd-postgres:5432/defectdojo`, `DD_CELERY_BROKER_URL=redis://dd-redis:6379/0`, `DD_SECRET_KEY`, `DD_CREDENTIAL_AES_256_KEY`, `DD_ADMIN_USER`, `DD_ADMIN_PASSWORD`, and `DD_ALLOWED_HOSTS=*`.
  - Volumes: `dd_postgres`, `dd_media`.
  - Service `dd-seed`: `*superset` image, `profiles: ["defectdojo"]`, mounts `./defectdojo:/opt/dd/seed:ro`, entrypoint `["/app/.venv/bin/python", "/opt/dd/seed/seed.py"]`, `restart: "no"`.
- Create: `defectdojo/seed.py`
- Modify: `.env.example`. Add `DD_PORT=8080`, `DD_DB_PASSWORD=defectdojo`, `DD_SECRET_KEY=<32+ chars dev placeholder>`, `DD_CREDENTIAL_AES_256_KEY=<exactly 32 chars dev placeholder>`, `DD_ADMIN_USER=admin`, `DD_ADMIN_PASSWORD=DojoAdmin!2026` and `DD_DEMO_USER_PASSWORD=DemoPassw0rd!2026`.
- Modify: `Makefile`:
  - `DDCOMPOSE := docker compose -f docker-compose.yml -f docker-compose.defectdojo.yml --profile defectdojo`
  - `defectdojo-up`: run `$(DDCOMPOSE) up -d`, then poll `http://localhost:$(DD_PORT)/api/v2/` until HTTP 401 or 200. Timeout 600 s; on timeout print `dd-initializer` logs and exit 1.
  - `defectdojo-seed`: `$(DDCOMPOSE) run --rm dd-seed`
  - `defectdojo-down`: `$(DDCOMPOSE) down`
- Test: `tests/integration/test_seed.py`

**Interfaces:**
- Produces, from `seed.py` (env: `DD_API_URL`, `DD_ADMIN_USER`, `DD_ADMIN_PASSWORD`, `DD_SYNC_USER`, `DD_SYNC_PASSWORD`, `DD_DEMO_USER_PASSWORD`). CLI flags: `--prefix STR` (default `''`, prepended to every Product Type name), `--findings N` (default 2000), `--print-mapping`. The last prints `INSERT INTO security.product_suites ...` for the prefixed names and exits.
  - **Product Types:** `gateway billing fraud storefront loyalty erp hr-portal ci-cd observability identity warehouse ml-platform legacy-tools`.
  - **Products:** 2–4 per type, named `<suite>-<noun>`.
  - **Products with simple risk acceptance:** half of them (alternating) get `enable_simple_risk_acceptance=true`.
  - **Engagements:** 1–3 per Product, named `<product>-repo<N>`, `engagement_type=CI/CD`.
  - **Tests:** one per (Engagement, chosen test type), with types from `Trivy Scan`, `Semgrep JSON Report`, `Gitleaks Scan`, `Checkov Scan` and `Dependency Check Scan`, looked up by name in `/api/v2/test_types/`.
  - **Findings:** `--findings` total, `random.Random(2026)`, posted to `/api/v2/findings/` with `found_by=[test_type_id]` and `numerical_severity` S0–S4. Mix:
    - ~70% active and verified
    - ~10% `is_mitigated` (active=false)
    - ~8% `false_p` (active=false, verified=false)
    - ~5% `risk_accepted`, only on risk-acceptance products (active=false)
    - ~7% `duplicate` (active=false, verified=false)
  - **Users** (`/api/v2/users/` with `password`):
    - `dd_sync` with a **global** `Reader` role (`/api/v2/global_roles/`).
    - `payments_manager` with `Writer` on `gateway`, `billing` and `fraud` via `/api/v2/product_type_members/`.
    - `retail_manager` with `Writer` on `storefront` and `loyalty`.
    - Role ids are looked up by name in `/api/v2/roles/`.
  - **Idempotency:** every object is fetched by name (users by username) before it is created. Findings are skipped for a Test that already has ≥ 1 finding.
  - **Output:** a one-line summary `seeded product_types=13 products=… findings=…`.

- [ ] **Step 1: Write the failing tests:**
  - `test_seed_counts`: via the admin token,
    - `/api/v2/product_types/?limit=100` has the 13 names.
    - `/api/v2/findings/?limit=1` has `count` within ±5% of 2000.
    - The set of `found_by` test type names over 500 findings equals the 5 names.
  - `test_seed_idempotent`: record the counts. The test is re-run after a second `make defectdojo-seed` in Step 4; counts must be unchanged.
  - `test_dd_sync_user_sees_all`: with the `dd_sync` token, `findings count` equals the admin's count.
  - `test_payments_manager_scoped`: with a `payments_manager` token, every finding's `related_fields...prod_type.name` is in `{gateway, billing, fraud}` and the count is > 0.
- [ ] **Step 2: Run** `make defectdojo-up && make test-integration T=tests/integration/test_seed.py`. Expected: FAIL (no product types).
- [ ] **Step 3: Implement** the compose file, `seed.py`, the `.env.example` additions and the Makefile targets.
- [ ] **Step 4: Run** `make defectdojo-seed && make defectdojo-seed && make test-integration T=tests/integration/test_seed.py`. Expected: 4 passed. Also record a real page for the fixtures: run `curl -s -H "Authorization: Token <admin>" "http://localhost:8080/api/v2/findings/?related_fields=true&limit=5&o=id" > tests/fixtures/findings_page_real.json`, then add `test_to_row_on_real_page` to `tests/unit/test_transform.py`, asserting every row has non-empty `product_suite`, `product`, `repo` and `defect_type`.
- [ ] **Step 5: Commit** `feat(defectdojo): dev-only DefectDojo 2.40.3 stack and idempotent mock seed`

---

### Task 8: Superset dataset, charts and demo users

**Files:**
- Modify: `superset/rbac.yaml`:
  - `datasets[0].dttm_col: found_at`.
  - Add demo users `payments_manager` (`[Gamma, Scan_Reader, Div_Payments]`, `expect_where: "division = 'payments'"`) and `retail_manager` (`Div_Retail`, `"division = 'retail'"`).
  - Add `defectdojo_public_url_env: DD_PUBLIC_URL` (documentation only).
- Modify: `superset/setup_rbac.py`:
  - `upsert_dataset` additionally upserts two calculated `TableColumn`s by `column_name`:
    - `finding_link`: the expression from Global Constraints, type `STRING`.
    - `severity_rank`: `multiIf(severity='critical',1,severity='high',2,severity='medium',3,severity='low',4,5)`, type `INTEGER`.
  - `_time_filter` subject: `found_at`.
  - Chart list in `upsert_dashboard`:
    - Keep the two "open" big numbers.
    - Rename "Findings by scanner" to **"Findings by defect type"**, with `groupby: ["defect_type"]`.
    - Use `x_axis: "found_at"` on the time chart.
    - Add **"Marked false positive (last 30 days)"**: `big_number_total`, filters `status = 'false_positive'` plus an adhoc SQL `last_status_update >= now() - INTERVAL 30 DAY`.
    - Add **"Findings to review"**:
      - `table`, `query_mode: "raw"`, `adhoc_filters: [_eq("status", "open")]`.
      - `all_columns: ["finding_link","severity","title","product_suite","product","repo","defect_type","found_at"]`.
      - `order_by_cols: ["[\"severity_rank\", true]", "[\"found_at\", true]"]`, `allow_render_html: true`, `row_limit: 1000`.
    - Delete the old Slice named "Findings by scanner" if it exists.
  - Native filters: add `product` (`parent="product_suite"`) and `defect_type`.
  - Layout includes the new charts.
- Modify: `superset/verify_rls.py`: after the loop, if the `security_lead` total is 0, print `RLS verification FAILED: dataset is empty (run make sync-full first)` and return 1.
- Test: `tests/integration/test_dashboard.py`

**Interfaces:**
- Consumes: the view (Task 1) and data from `make sync-full` (Tasks 6–7).
- Produces: the dashboard slug is unchanged, and the chart name "Findings to review" is used by docs and Task 9.

- [ ] **Step 1: Write the failing tests:**
  - `test_findings_table_links_scoped`:
    1. Log in as `payments_manager` (reuse `login` from `verify_rls.py` by importing it with `sys.path` set to `superset/`).
    2. POST `/api/v1/chart/data` in raw mode with columns `finding_link, product_suite` and `force: true`.
    3. Assert every `product_suite` is in `{gateway, billing, fraud}`.
    4. Assert every `finding_link` matches `^<a href="http://localhost:8080/finding/\d+" target="_blank">#\d+</a>$`.
  - `test_unassigned_sees_no_links`: `unassigned_user` gets 0 rows.
  - `test_charts_exist`: the dashboard `repo-scan-results` has 8 charts, including "Findings to review" and "Marked false positive (last 30 days)", and no "Findings by scanner".
- [ ] **Step 2: Run:**
  ```
  make reset up migrate defectdojo-up defectdojo-seed rbac && make verify; echo exit=$?
  ```
  Expected: `RLS verification FAILED: dataset is empty` and `exit=1`. This is Review Focus 6.

  Then run `make sync-full && make test-integration T=tests/integration/test_dashboard.py`. Expected: FAIL (chart missing).
- [ ] **Step 3: Implement** the changes to `rbac.yaml`, `setup_rbac.py` and `verify_rls.py`.
- [ ] **Step 4: Run** `make rbac verify && make test-integration T=tests/integration/test_dashboard.py`. Expected: `RLS verification PASSED` (11 users) and 3 passed.
- [ ] **Step 5: Commit** `feat(superset): DefectDojo columns, review-link table, false-positive KPI, manager demo users`

---

### Task 9: End-to-end tests against real DefectDojo

**Files:**
- Create: `tests/integration/test_e2e_sync.py`
- Create: `tests/integration/dd.py` with these helpers:
  - `dd_admin() -> requests.Session`: token from `api-token-auth` using `.env` admin credentials.
  - `run_sync(mode: str) -> SyncResult`: builds `Settings.from_env(os.environ)` and calls `run_incremental` / `run_full` directly.

**Interfaces:**
- Consumes: everything above. Each test restores what it changed in a `finally` block.

- [ ] **Step 1: Write the tests.** Tests 1–4 run in this order:
  1. `test_false_positive_flow`:
     1. Pick an open payments finding id from the view.
     2. `PATCH /api/v2/findings/{id}/ {"false_p": true, "active": false, "verified": false}`.
     3. `run_sync("incremental")`.
     4. The view row's status is `false_positive`, and `count() WHERE finding_id=id` is 1.
     5. As `payments_manager` via Superset chart data, the "Marked false positive (last 30 days)" query returns ≥ 1.
  2. `test_moved_product_leaves_old_division`:
     1. Pick a `gateway` product.
     2. `PATCH /api/v2/products/{pid}/ {"prod_type": <storefront id>}`, then run an incremental sync.
     3. Assert the view has 0 rows with `product_id=pid AND division='payments'`, and > 0 with `division='retail'`.
     4. Through Superset as `payments_manager`, 0 rows for that product. As `retail_manager`, > 0.
     5. Restore the product and sync again.
  3. `test_mapping_change`:
     1. As the ClickHouse admin, `ALTER TABLE security.product_suites DELETE WHERE product_suite='loyalty'` and insert `('data','loyalty')`, then run an incremental sync.
     2. `loyalty` rows now have `division='data'`.
     3. Restore and sync.
  4. `test_deleted_finding_tombstoned`: `DELETE /api/v2/findings/{id}/`, then a full sync. `tombstoned >= 1` and the id is absent.
  5. `test_guard_on_reduced_permissions`:
     1. Delete `dd_sync`'s global role and add `Reader` product_type_members on `gateway` only.
     2. A full sync raises `GuardError`.
     3. `live_count()` is unchanged.
     4. `finally`: restore the global role and remove the membership.
- [ ] **Step 2: Run** `make test-integration T=tests/integration/test_e2e_sync.py`. Expected: 5 passed. If a test fails, fix the owning module (Tasks 2–5) and add a unit test that reproduces it there first.
- [ ] **Step 3: Run the whole suite:** `make test-unit test-integration verify`. Expected: all pass, then `RLS verification PASSED`.
- [ ] **Step 4: Commit** `test: end-to-end sync tests against DefectDojo 2.40.3`

---

### Task 10: Airflow 2.10 DAGs and dev Airflow

**Files:**
- Create: `airflow/dags/defectdojo_clickhouse_sync.py`
- Create: `docker-compose.airflow.yml`. Service `airflow`, `apache/airflow:2.10.5`, `profiles: ["airflow"]`, runs `airflow standalone`.
  - Port `127.0.0.1:8081:8080`.
  - Mounts `./airflow/dags:/opt/airflow/dags:ro`.
  - Environment:
    - `AIRFLOW_CONN_DEFECTDOJO_API`: JSON form, `{"conn_type":"http","host":"http://defectdojo-nginx:8080","login":"${DD_SYNC_USER}","password":"${DD_SYNC_PASSWORD}"}`.
    - `AIRFLOW_CONN_CLICKHOUSE_SCANS`: `{"conn_type":"http","host":"http://clickhouse:8123","login":"${CLICKHOUSE_SYNC_USER}","password":"${CLICKHOUSE_SYNC_PASSWORD}"}`.
    - `AIRFLOW_VAR_DEFECTDOJO_PUBLIC_URL=${DD_PUBLIC_URL}`.
    - `_AIRFLOW_WWW_USER_PASSWORD` from `.env` (`AIRFLOW_ADMIN_PASSWORD=admin`).
- Modify: `Makefile`:
  - `airflow-demo`: `docker compose -f docker-compose.yml -f docker-compose.airflow.yml --profile airflow up -d airflow`.
  - `dag-check`: runs the DagBag check below in `apache/airflow:2.10.5`.

**Interfaces:**
- Consumes: `Settings`, `DefectDojoClient.from_settings`, `FindingStore`, `ClickHouseClient`, `run_incremental`, `run_full`, `make_session`.
- Produces:
  - DAG ids `defectdojo_sync_incremental` (`schedule="*/15 * * * *"`) and `defectdojo_sync_full` (`schedule="0 2 * * *"`), both `catchup=False`, `max_active_runs=1`, `start_date=datetime(2026, 1, 1)`, `tags=["defectdojo","clickhouse"]`.
  - Each DAG has one `@task` that calls the matching run function and returns `dataclasses.asdict(result)`. A `GuardError` propagates, so the task fails.
  - `settings_from_airflow() -> Settings`:
    - Uses `BaseHook.get_connection` on `defectdojo_api` (`host`; `password` is the token when `login` is empty, otherwise user+password) and `clickhouse_scans`.
    - Reads `extra_dejson.get("verify", True)`.
    - Reads `Variable.get("defectdojo_public_url", default_var=<api host>)`.

- [ ] **Step 1: Write the check first** as the `dag-check` Makefile target:
  ```
  docker run --rm -v $(CURDIR)/airflow/dags:/opt/airflow/dags:ro apache/airflow:2.10.5 bash -c "airflow db migrate >/dev/null 2>&1 && python -c \"from airflow.models import DagBag; d=DagBag('/opt/airflow/dags', include_examples=False); assert not d.import_errors, d.import_errors; assert {'defectdojo_sync_incremental','defectdojo_sync_full'} <= set(d.dag_ids), d.dag_ids; print('dag-check OK')\""
  ```
- [ ] **Step 2: Run** `make dag-check`. Expected: FAIL (assertion: DAG ids missing).
- [ ] **Step 3: Implement** the DAG file and `docker-compose.airflow.yml`.
- [ ] **Step 4: Run** `make dag-check`. Expected: `dag-check OK`. Then run:
  ```
  make airflow-demo
  docker compose -f docker-compose.yml -f docker-compose.airflow.yml --profile airflow exec airflow airflow dags test defectdojo_sync_incremental
  ```
  Expected: the task succeeds and the log shows a JSON-like result dict.
- [ ] **Step 5: Commit** `feat(airflow): DefectDojo sync DAGs for Airflow 2.10 and dev Airflow compose`

---

### Task 11: CI, release bundle, image docs copy

**Files:**
- Modify: `.github/workflows/ci.yml`:
  - Set `timeout-minutes: 90`.
  - Add `make test-unit` and `make dag-check` before "Start stack".
  - Replace the "Apply RBAC / RLS" and "Verify RLS" steps with `make migrate defectdojo-up defectdojo-seed sync-full rbac verify test-integration`.
  - On failure, also print `docker compose -f docker-compose.yml -f docker-compose.defectdojo.yml --profile defectdojo logs --tail 100 dd-uwsgi dd-initializer`.
  - `make scan` is unchanged; it scans only the 4 shipped images.
  - After `verify`, run `make airflow-demo` and then `airflow dags test defectdojo_sync_incremental` (the command from Task 10 Step 4), as spec §6.6 requires one real Airflow task run in CI.
- Modify: `.github/workflows/release.yml`: the bundle `tar` adds `airflow defectdojo docker-compose.defectdojo.yml docker-compose.airflow.yml tests`.
- Modify: `docker/superset/Dockerfile`: add `COPY airflow/ /app/docs/airflow/` and `COPY defectdojo/ /app/docs/defectdojo/`, plus the two compose files, next to the existing docs copies.
- Modify: `.dockerignore`: add `tests/fixtures/*.json` only if size matters (skip otherwise).

- [ ] **Step 1: Run locally** `make build scan`. Expected: exit 0, with 0 fixable HIGH/CRITICAL in the 4 images and no repo secret or misconfig findings. If the Trivy secret scanner flags a `.env.example` placeholder, change the placeholder text, not the scanner config.
- [ ] **Step 2: Run** `docker run --rm --entrypoint ls ghcr.io/abralock/superset-clickhouse:latest /app/docs/airflow/dags/dd_sync`. Expected: the module files are listed.
- [ ] **Step 3: Commit, push the branch and open a PR.** Expected: CI is green. Paste the CI run URL into the PR.
- [ ] **Step 4: Commit** `ci: DefectDojo e2e, unit tests, DAG check; ship sync files in bundle and image`

---

### Task 12: Documentation and manual validation

**Files:**
- Modify: `AGENTS.md`:
  - §1: data source is now DefectDojo.
  - §2: new data-flow diagram from spec §6.1.
  - §3: layout, including the new files.
  - §4.4: add the invariants "the dataset is the view; never `FINAL`" and "table key stays `finding_id`".
  - §5: replace "Connect real scanner data" with "DefectDojo sync". Cover:
    - Airflow connections and variable (spec §6.3 table).
    - The DefectDojo service user (global Reader).
    - `product_suites` maintenance SQL.
    - `--prefix` seeding into a corporate test instance.
    - Guard behaviour.
  - §7: new `.env` variables.
  - §9: troubleshooting rows:
    - Unmapped suite warning
    - `GuardError`
    - Dashboard empty before the first sync
    - Link points to the wrong host (`DD_PUBLIC_URL`)
    - DefectDojo 403 on click: the manager lacks Writer on that Product Type
- Modify: `README.md`: add a "DefectDojo demo" section with the 5-step demo script from spec §6.6, and update the quick start to `make up migrate defectdojo-up defectdojo-seed sync-full rbac verify`.
- Modify: `docs/MANUAL_SETUP.md`: new section "Switching to DefectDojo data (Superset 4.1.x/6.1.x by hand)", following spec §6.5 steps 1–6 exactly, with the `finding_link` and `severity_rank` expressions and the "Render columns in HTML format" checkbox. Put the spec §10 deferred questions at the top as a "before you start" checklist.

- [ ] **Step 1: Run the manual demo in a browser:**
  1. Start from `make reset`, then run the README demo end to end.
  2. Click a link as `payments_manager`, mark the finding false positive in DefectDojo with a note, and run `make sync`. Confirm the KPI changes.
  3. As `retail_manager`, open a payments finding URL and confirm DefectDojo denies access.
  4. Take screenshots of each step: the dashboard row, the DefectDojo page, the KPI after the sync, and the denial.
- [ ] **Step 2: Record** the results and screenshots in the PR description under "Manual validation".
- [ ] **Step 3: Commit** `docs: DefectDojo sync in AGENTS, README and manual setup`
