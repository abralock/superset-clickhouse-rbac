# AGENTS.md — guide for AI assistants (and humans) working on this project

This file is written for an AI assistant running **inside an air-gapped corporate
network with no internet access**. Everything needed to understand, operate and
change the project is here or in the files it points to. When this file and
your general knowledge disagree, trust this file: it was verified against the
exact versions shipped.

---

## 1. What this is

A **security dashboard of repository scan results** (SAST, SCA, secrets, IaC,
container findings). **DefectDojo is the only source of the findings**: a sync
(Airflow DAG, or `make sync` in the demo) copies them into ClickHouse, and the
dashboard links every finding back to its DefectDojo page, where a manager
triages it (for example marks it false positive). Superset never writes to
DefectDojo. Built on:

| Component | Version | Role |
|---|---|---|
| Apache Superset | **6.1.0** | Dashboards, login, role-based access, Row Level Security (RLS) |
| DefectDojo | 2.40 (already running in the corporate network). The test copy is **3.6.201**, with optional Keycloak sign-in; the sync works with both | Source of truth for findings and their status |
| Airflow | 2.10 (already running in the corporate network; the DAG file also runs on 3.x, §5 "Moving the corporate Airflow from 2.10 to 3"). The test sandbox runs our hardened 3.4.1 image | Runs the sync DAGs `defectdojo_sync_incremental` / `defectdojo_sync_full` |
| ClickHouse | 25.8 LTS | Stores the findings: table `security.defectdojo_findings`, view `security.repo_scan_results` (the Superset dataset) |
| PostgreSQL | 17 (alpine) | Superset's own metadata DB (users, roles, dashboards, RLS rules) |
| Valkey | 8 (alpine) | Cache (Redis-compatible, BSD licence) |

DefectDojo vocabulary used below (the same in 2.40 and 3.x): **Product Type** = product suite,
**Product** = one repo of a suite, named `<suite>:<repo>`, **Engagement** = the repo's source system (`gitlab`, `azure`),
**Test type** = defect type. The pages of 3.6 say *Organization* for Product Type and *Asset* for Product; the API keeps
the old names. (An earlier layout, Product = product and Engagement = repo, is still read: §5 "DefectDojo sync".)

**The core requirement:** the company has **5 divisions**. Each person may only
see scan results for the **product suites owned by their division**. A security
leadership group sees everything. This is enforced by Superset **Row Level
Security**, not by separate dashboards: everyone opens the *same* dashboard and
Superset adds a `WHERE` clause to every query depending on who is logged in.

Upstream history: the project started on Superset 4.1.1 (the version in the
original production environment). It moved to 6.1.0 because 4.1.x has
unfixed HIGH CVEs, including **CVE-2025-48912, an RLS bypass via SQL
injection**. A 4.1.1 metadata DB upgrades in place to 6.1.0 with
`superset db upgrade`, and the RLS rules keep working unchanged (tested: all
RLS test cases pass on a migrated 4.1.1 DB).

---

## 2. Architecture and data flow

```
 scanners ─► DefectDojo ──GET /api/v2/findings/?related_fields=true──► Airflow DAG (or `make sync`)
                                                                 │ lookup product_suite → division
                                                                 │ (security.product_suites)
                                                                 ▼   user dd_sync (INSERT)
              ClickHouse  security.defectdojo_findings  (ReplacingMergeTree, key finding_id)
                                  │
              VIEW security.repo_scan_results = latest, non-deleted row per finding
                                  ▲   ◄── Superset dataset (RLS rules attached here)
                                  │ SELECT only, user superset_ro (readonly=2)
                                  │
 browser ──login──► Superset 6.1 ──► builds SQL for each chart
                        │              + RLS: WHERE (1=0 OR division='payments') AND ...
                        │                   chosen from the logged-in user's roles
                        ├──► Postgres  (users, roles, RLS rules, dashboards)
                        └──► Valkey    (query/result cache; cache keys include RLS)

 Dashboard table "Findings to review": link ──► <DefectDojo public URL>/finding/<id>
                        (manager marks false positive there; the next sync updates the dashboard)
```

Containers (see `docker-compose.yml`):

| Service | Image | Notes |
|---|---|---|
| `superset-init` | `ghcr.io/abralock/superset-clickhouse` | One-shot: DB migrations, admin user, built-in roles (`/app/docker/bootstrap.sh`) |
| `superset` | same | Web app on port 8088 |
| `clickhouse` | `ghcr.io/abralock/repo-scan-clickhouse` | Runs `clickhouse/initdb/*` on first start (schema, read-only user, demo data) |
| `postgres` | `ghcr.io/abralock/repo-scan-postgres` | Metadata DB |
| `valkey` | `ghcr.io/abralock/repo-scan-valkey` | Cache |
| `dd-sync` | same image as `superset` | One-shot runner of the sync (`make sync` / `make sync-full`), profile `sync`. Runs the same `dd_sync` Python package the DAGs call |

Test only (local, CI, and a test machine inside the air gap). Two more images, used only by the test DefectDojo
(`amd64` only, built from the official upstream images, see §8 "DefectDojo images"):

| Service | Image | Notes |
|---|---|---|
| `dd-uwsgi`, `dd-celeryworker`, `dd-celerybeat`, `dd-initializer` | `ghcr.io/abralock/repo-scan-defectdojo` (`DD_DJANGO_IMAGE`) | `defectdojo/defectdojo-django:3.6.201` + OS security upgrades + the Keycloak add-on (off by default); runs as uid 1001 |
| `defectdojo-nginx` | `ghcr.io/abralock/repo-scan-defectdojo-nginx` (`DD_NGINX_IMAGE`) | `defectdojo/defectdojo-nginx:3.6.201` + `apk upgrade` |

These two images are scanned by the same gate (`make scan-defectdojo`, 0 fixable HIGH/CRITICAL, CI job
`defectdojo-images`) but are **not** in `airgap-images-amd64.tar.gz` (that file keeps exactly the four production
images). They ship separately as `airgap-defectdojo-amd64.tar.gz` (`make save-defectdojo`). The test-only **Airflow**
image `ghcr.io/abralock/repo-scan-airflow` (hardened Airflow 3.4.1, amd64 + arm64, §8) is the seventh image: also gated
(`make scan-airflow`, CI job `airflow-image`), also not in `airgap-images-amd64.tar.gz`, shipped as
`airgap-airflow-amd64.tar.gz` (`make save-airflow`). The corporate network already runs its own Airflow, so production
never needs it. The test Keycloak (`quay.io/keycloak/keycloak:26.4`) is the upstream image: not built, scanned or shipped
by us. The three **compose files** are included in the deploy bundle and in `/app/docs/`:

| Compose file | Make target | What |
|---|---|---|
| `docker-compose.defectdojo.yml` | `make defectdojo-up`, `defectdojo-seed`, `defectdojo-down` | DefectDojo 3.6.201 on the hardened images above (`DD_DJANGO_IMAGE`: uwsgi, celery, initializer; `DD_NGINX_IMAGE`: nginx; override only to use other copies). Its database and Celery broker run on this project's hardened `repo-scan-postgres` / `repo-scan-valkey` images. UI on `${DD_PORT:-8080}` |
| `docker-compose.keycloak.yml` | `make keycloak-up`, `test-keycloak`, `keycloak-down` | Keycloak 26.4 in development mode (`KEYCLOAK_IMAGE` overrides the image) with the realm in `keycloak/realm.json`, and Keycloak sign-in switched on in the test DefectDojo. Used on top of the file above. UI on `${KEYCLOAK_PORT:-8180}` (§5 "Keycloak sign-in for DefectDojo") |
| `docker-compose.airflow.yml` | `make airflow-demo` (`make dag-check` does not use this file: it runs `docker run $(AIRFLOW_IMAGE)`) | Hardened Airflow 3.4.1 (`${IMAGE_REGISTRY}/repo-scan-airflow:${IMAGE_TAG}`; `AIRFLOW_IMAGE` overrides it) running `airflow standalone` with `airflow/dags` mounted and both connections and the Variable preset, UI on `${AIRFLOW_PORT:-8082}` (user `admin`, password `AIRFLOW_ADMIN_PASSWORD`) |

In production you may already have Postgres / ClickHouse / a cache: point the
`.env` variables at them and run only `superset-init` + `superset`.

---

## 3. Where things are

Repository layout (the same files are inside the Superset image under `/app/docs/`):

```
AGENTS.md                         this file
README.md                         human quick start
docs/MANUAL_SETUP.md              step-by-step manual setup of roles + RLS in the web UI
docs/DEFECTDOJO_ACCESS.md         who sees what in DefectDojo: suites, people and groups in the web pages, with screenshots (3.6 and 2.40)
docs/AI_FINDINGS.md               AI scan findings that stay the same finding when lines or wording change: JSON file, prompt, moving old findings
docs/REPO_SOURCE.md               flow diagrams and screenshots of the repo source (Engagements gitlab / azure)
docs/presentation/                leadership briefing: PowerPoint deck, the brief to recreate it, two screenshots (synthetic data)
docker-compose.yml                full stack
.env.example                      every setting; copy to .env
Makefile                          up / rbac / verify / scan / save ...
docker/superset/Dockerfile        hardened Superset image (see §8)
docker/superset/requirements-security.txt   Python drivers + CVE upgrades, with reasons
docker/superset/superset_config.py          Superset config (env-driven) + override hook
docker/superset/bootstrap.sh      db upgrade + create admin + superset init
docker/{clickhouse,postgres,valkey}/Dockerfile   patched supporting images
docker/defectdojo/                hardened DefectDojo app image (Dockerfile + requirements-security.txt, see §8); amd64
docker/defectdojo/keycloak/       the Keycloak sign-in add-on: Django app dojo_keycloak + local_settings.py that activates it (§5)
docker/defectdojo-nginx/Dockerfile   hardened DefectDojo nginx image; amd64
docker/airflow/                   hardened test Airflow 3.4.1 image (Dockerfile + requirements-security.txt, see §8); amd64 + arm64
clickhouse/initdb/01_schema.sh    product_suites + read-only user; calls the migration below (runs once on empty volume)
clickhouse/initdb/02_seed.sql     SYNTHETIC product_suites mapping for the demo (suite names = DefectDojo Product Types)
clickhouse/migrations/001_defectdojo.sh   idempotent: table defectdojo_findings, view repo_scan_results, user dd_sync,
                                  renames an old repo_scan_results TABLE to repo_scan_results_legacy (`make migrate`)
airflow/dags/defectdojo_clickhouse_sync.py   the two DAGs (thin wrappers; run on Airflow 3.4.1 and 2.10)
airflow/dags/dd_sync/             sync logic, plain Python 3.8+ with only `requests`; no Airflow imports
                                  (also the CLI: `python -m dd_sync incremental|full`)
defectdojo/seed.py                mock data + users in a DefectDojo 2.40 or 3.x (`--prefix`, `--print-mapping`)
defectdojo/ai_findings.py         for the team's own AI scan script: stable IDs, import, moving old findings (one file, copied alone; §5)
docker-compose.defectdojo.yml     test only: DefectDojo 3.6.201 on the hardened images
docker-compose.keycloak.yml       test only: a Keycloak, and Keycloak sign-in in the test DefectDojo
keycloak/                         test only: realm.json (client, groups, demo users) and groups.yaml (Keycloak group -> Product Types)
docker-compose.airflow.yml        test only: hardened Airflow 3.4.1 (docker/airflow) with the DAGs; `AIRFLOW_IMAGE` overrides the image
tests/unit, tests/integration     unit tests (no stack) and end-to-end tests (stack + DefectDojo); tests/integration/test_defectdojo_smoke.py
                                  is the UI smoke test of the DefectDojo images (login, static files, close form, import)
                                  test_keycloak_login.py: real sign-ins through the test Keycloak (`make test-keycloak`)
tests/defectdojo/                 run_unittests.sh (DefectDojo's own unit tests in an image, extended by Dockerfile.unittests),
                                  compare_unittests.py (diff against the baseline), run_keycloak_tests.sh + keycloak/ (add-on tests)
tests/fixtures/defectdojo-unittest-baseline-3.6.201.txt   ids of the tests that fail on the upstream image: empty, none fails (§8)
tests/perf/view_bench.sh          benchmark of the view at 1M/5M findings (not run in CI)
superset/rbac.yaml                *** the access model: divisions, roles, users ***
superset/setup_rbac.py            applies rbac.yaml to Superset (idempotent); also builds the dashboard
superset/verify_rls.py            proves each user sees exactly the right rows
.github/workflows/ci.yml               build + vulnerability gate + end-to-end RLS test + Keycloak sign-in; job `defectdojo-images` gates the two DefectDojo images and runs
                                  the add-on tests, `airflow-image` gates the Airflow image, `sync-defectdojo-2-40` repeats the sync and the
                                  RLS test against DefectDojo 2.40.3 (the 6.1.0-r7 images)
.github/workflows/defectdojo-unittests.yml   DefectDojo's unit tests on the hardened image vs the upstream baseline (§8)
.github/workflows/release.yml     publishes seven images to ghcr.io + air-gap bundle (three image tarballs: production, DefectDojo, Airflow)
```

Inside the Superset image:

| Path | Content |
|---|---|
| `/app/pythonpath/superset_config.py` | active config |
| `/app/pythonpath/superset_config_override.py` | **optional, you mount it**: site settings (LDAP, CSP…) |
| `/app/rbac/` | `rbac.yaml`, `setup_rbac.py`, `verify_rls.py` (compose mounts `./superset` over it) |
| `/app/docs/` | copy of this repository's docs and deploy files, including `airflow/dags/`, `defectdojo/` and `keycloak/` |
| `/app/.venv/` | Superset's Python environment (use `/app/.venv/bin/python`) |

Get the deploy files out of the image when you only have the image:

```bash
mkdir repo-scan && cd repo-scan
docker run --rm --entrypoint tar ghcr.io/abralock/superset-clickhouse:<tag> -C /app/docs -cf - . | tar -xf -
```

---

## 4. The access model (most important section)

### 4.1 Building blocks

| Role | Permissions | Who gets it |
|---|---|---|
| `Gamma` | built-in read-only UI; **no SQL Lab**; datasets read-only | every viewer |
| `Scan_Reader` | `datasource_access` on the scan dataset(s) | every viewer |
| `Div_Payments`, `Div_Retail`, `Div_Enterprise`, `Div_Platform`, `Div_Data` | **none** — exists only so RLS can recognise the division | members of that division |
| `Suite_<Name>` (optional) | none — narrows a user to some product suites | special cases |
| `Sec_Leadership` | none — excluded from the deny rule, so sees all rows | security leadership |
| `Admin` | everything; also excluded from the deny rule | platform admins |

A normal division user therefore has exactly: **`Gamma` + `Scan_Reader` + `Div_<X>`**.

### 4.2 RLS rules created by `setup_rbac.py`

| Name | Type | Roles | Group key | Clause |
|---|---|---|---|---|
| `deny_all_by_default` | **Base** | `Admin`, `Sec_Leadership` (these are *excluded*) | `division` | `1 = 0` |
| `division_payments` | Regular | `Div_Payments` | `division` | `division = 'payments'` |
| `division_<x>` (one per division) | Regular | `Div_<X>` | `division` | `division = '<x>'` |
| `suite_suite_payments_gateway` | Regular | `Suite_Payments_Gateway` | `suite` | `product_suite IN ('gateway')` |

### 4.3 Exact semantics (verified in Superset 6.1.0 source)

Source: `superset/security/manager.py` → `get_rls_filters()` and
`superset/connectors/sqla/models.py` → `get_sqla_row_level_filters()`.
These are identical in 4.1.1 and 6.1.0.

1. A **Regular** rule applies to users who have **any** of its roles.
2. A **Base** rule applies to **every** user **except** those who have one of its roles.
3. Rules are collected per dataset (a rule only affects the datasets listed on it).
4. Rules with the **same group key** are combined with **OR**.
   Groups, and rules without a group key, are combined with **AND**.
5. **Admin has no automatic bypass.** That is why `Admin` is listed as an exclusion on the Base rule.
6. Clauses are SQL in the **ClickHouse dialect** and may use Jinja
   (e.g. `{{ current_username() }}`).
7. Query cache keys include the RLS rules, so cached results never leak across divisions.

Resulting WHERE clauses:

| User roles | Effective filter | Sees |
|---|---|---|
| `Div_Payments` | `(1=0 OR division='payments')` | payments only |
| `Div_Payments` + `Div_Retail` | `(1=0 OR division='payments' OR division='retail')` | both |
| `Div_Payments` + `Suite_Payments_Gateway` | `(1=0 OR division='payments') AND (product_suite IN ('gateway'))` | payments/gateway |
| `Sec_Leadership` | none | everything |
| no `Div_*` role | `(1=0)` | **nothing** (fail-closed) |

The Base `1 = 0` rule makes the system **fail closed**: someone given
`Scan_Reader` but no division sees an empty dashboard, not all data.

### 4.4 Invariants — never break these

- Do **not** delete or edit `deny_all_by_default`, or change its group key away from `division`.
- Every division rule must use group key `division`. Without it, multi-division users get `AND` → zero rows.
- Every dataset that contains scan rows must be listed under `datasets:` in `rbac.yaml`,
  so it carries the rules. **A dataset without the rules shows all rows to anyone with access to it.**
- Do not give `Div_*`, `Scan_Reader` or `Gamma` users `all_datasource_access`,
  `all_database_access`, SQL Lab, or dataset write permissions.
- The ClickHouse connection stays hidden from SQL Lab (`expose_in_sqllab = False`).
- Division values in ClickHouse must match `rbac.yaml` keys **exactly** (case-sensitive).
  Rows with an unknown division are visible only to `Admin`/`Sec_Leadership`.
- **The Superset dataset is the VIEW `security.repo_scan_results`** (`GROUP BY finding_id`, every column
  `argMax(..., synced_at)`, tombstones dropped with `HAVING`). **Never replace it with `FINAL`** or point
  the dataset at the table: Superset's RLS `WHERE` is applied outside the view, and with `FINAL` whether
  ClickHouse filters before or after removing old row versions depends on version and settings
  (`optimize_move_to_prewhere_if_final`, `use_skip_indexes_if_final`). Filtering first would let a stale row
  of the old division through. With `GROUP BY`, an outer filter on a non-key column can only run after grouping.
- **The key of `security.defectdojo_findings` stays `ORDER BY finding_id` only.** With `division` or
  `product_suite` in the key, a Product moved to another Product Type would leave its old row under the old
  division, and that division would keep seeing the finding.
- `superset_ro` has `SELECT` on `security.*`, so it can also read the raw tables `defectdojo_findings`
  and `repo_scan_results_legacy`. **They carry no RLS: never create a Superset dataset on them.**
- After any access change, run `make verify` (or `verify_rls.py`). It must print `RLS verification PASSED`.

---

## 5. Common tasks

All `make` targets run from the repo root with the stack up. Without `make`,
use the `docker compose exec ...` command shown in the `Makefile`.

### First deployment (air-gapped)

1. Transfer the release files `airgap-images-amd64.tar.gz`, `deploy-bundle.tar.gz`, `SHA256SUMS`.
2. `sha256sum -c --ignore-missing SHA256SUMS` (`SHA256SUMS` also lists the optional test archives; `--ignore-missing` checks only the files you downloaded. On macOS use `shasum -a 256 -c` on the files you have.)
3. `gunzip -c airgap-images-amd64.tar.gz | docker load`
   (or mirror the `ghcr.io/abralock/*` images into the internal registry and set `IMAGE_REGISTRY` in `.env`)
4. `tar xzf deploy-bundle.tar.gz && cp .env.example .env`, then set **every** password and
   `SUPERSET_SECRET_KEY` (`openssl rand -base64 42`).
5. Production: **replace `clickhouse/initdb/02_seed.sql`** (the demo `product_suites` mapping) with your real
   mapping, or delete it and load the mapping afterwards (§ DefectDojo sync, "Mapping `product_suites`"). Never
   leave the demo suites in.
6. `docker compose up -d --wait` (a fresh ClickHouse volume creates the DefectDojo layout directly; an existing
   ClickHouse needs `make migrate`, see § DefectDojo sync).
7. Apply the access model **without demo users**: `make rbac-prod`
8. Connect DefectDojo (§ DefectDojo sync) and run the full sync once.
9. Create real users (§ onboarding) or configure LDAP (§ LDAP), then test with one user per division.

The production download `airgap-images-amd64.tar.gz` holds only the four production images. The corporate network
already runs DefectDojo and Airflow, so production never needs their images. For a **test machine** the release also
has `airgap-defectdojo-amd64.tar.gz` (the two hardened DefectDojo images) and `airgap-airflow-amd64.tar.gz` (the hardened
Airflow 3.4.1 image). The deploy
bundle contains `airflow/dags/` (with its `.airflowignore`), `defectdojo/seed.py`, `keycloak/`, the tests and the three test
compose files (`docker-compose.defectdojo.yml`, `docker-compose.keycloak.yml`, `docker-compose.airflow.yml`) (§ DefectDojo sync, "Inside the air gap").

### Upgrade an existing Superset 4.1.x production instance

1. **Back up the Postgres metadata DB** (`pg_dump`). Migrations are one-way.
2. Point `.env` at the existing metadata DB, then run `docker compose up superset-init` (runs `superset db upgrade`).
3. Start `superset`, then run `setup_rbac.py --no-demo-users` (idempotent; it updates rules in place).
4. Run `verify_rls.py` against a staging copy with demo users, or test manually with real accounts.

### Upgrade an existing deployment to the DefectDojo release

**New `.env` variables.** Add these to an existing `.env` **before** `make migrate` / `make sync` (copy them from
`.env.example`), then run `docker compose up -d` so the `clickhouse` and `superset` containers are recreated
with them (`make migrate` runs inside the running `clickhouse` container and sees only the environment it was
created with):

| Variable | Needed for | What fails without it |
|---|---|---|
| `CLICKHOUSE_SYNC_USER`, `CLICKHOUSE_SYNC_PASSWORD` | `make migrate` (creates the user), `make sync` | `make migrate` creates the table and view, then stops with a ClickHouse `Syntax error` at `CREATE USER` (empty user name); the sync cannot log in |
| `DD_API_URL`, `DD_PUBLIC_URL`, `DD_API_TOKEN` (or `DD_SYNC_USER` + `DD_SYNC_PASSWORD`), `DD_VERIFY` | `make sync` / `make sync-full` (the CLI); Airflow uses its connections instead | the sync exits 1 (`KeyError: 'DD_API_URL'` or `set DD_API_TOKEN, or both DD_SYNC_USER and DD_SYNC_PASSWORD`); an empty `DD_PUBLIC_URL` makes every dashboard link use `DD_API_URL` |
| `DD_PORT`, `DD_DB_PASSWORD`, `DD_SECRET_KEY`, `DD_CREDENTIAL_AES_256_KEY`, `DD_ADMIN_*`, `DD_DEMO_USER_PASSWORD`, `AIRFLOW_*` | test DefectDojo and Airflow only | nothing in production |
| `KEYCLOAK_*`, `DD_KEYCLOAK_CLIENT_SECRET` | test Keycloak only | nothing: the compose file has the same defaults |

**Test machines: delete `DD_DJANGO_IMAGE` and `DD_NGINX_IMAGE` from an existing `.env`.** A `.env` copied from
v6.1.0-r4's `.env.example` sets them to the upstream Docker Hub images (`defectdojo/defectdojo-django:2.40.3`, ...).
Compose uses them instead of the hardened defaults, **without any warning**, so the test DefectDojo would silently
run the unhardened images. Delete or comment out both lines (current `.env.example` has them empty), unless you
deliberately use internal-registry copies. Also set `IMAGE_TAG` to the release whose tarballs you loaded: an old `IMAGE_TAG=6.1.0-r4` points at `repo-scan-defectdojo:6.1.0-r4`, which never existed, and compose would try to build it. Check with `docker compose -f docker-compose.yml -f docker-compose.defectdojo.yml --profile defectdojo config | grep image:`.

### Upgrade to the release with DefectDojo 3.6 (test DefectDojo) and Keycloak sign-in

Production (Superset, ClickHouse, the corporate DefectDojo 2.40) needs no change: no migration, no new variable. Copy the
new `airflow/dags/` into the Airflow DAG folder; it works with 2.40 as before, and it **must** be there before the
corporate DefectDojo moves to 3.x (the older sync looks for a global role, which 3.x does not have, so it would never
remove findings of deleted Products).

A **test machine** gets a new, empty DefectDojo 3.6.201:

- Its volumes have new names (`dd36_postgres`, `dd36_media`). The 2.40 volumes are neither opened nor migrated and
  stay on the disk. Delete them when you no longer need them:
  `docker volume rm repo-scan-dashboard_dd_postgres repo-scan-dashboard_dd_media`.
- Delete `DD_DJANGO_IMAGE` / `DD_NGINX_IMAGE` from `.env` (see above): with a 2.40.3 image there, 2.40 would write into the
  3.6 volumes. If that happened: `make defectdojo-down`, then
  `docker volume rm repo-scan-dashboard_dd36_postgres repo-scan-dashboard_dd36_media`.
- Then `make defectdojo-up defectdojo-seed sync-full`: a **full** sync, because the new DefectDojo numbers its findings
  from 1 again.

**Testing against DefectDojo 2.40.** The images of release 6.1.0-r7 (`repo-scan-defectdojo:6.1.0-r7`,
`repo-scan-defectdojo-nginx:6.1.0-r7`, in that release's `airgap-defectdojo-amd64.tar.gz`) are 2.40.3 and run with the
current compose file. Use a compose project of its own, so that 2.40 and 3.6 never share a volume:

```bash
make defectdojo-down down                       # frees the ports; the data stays
export COMPOSE_PROJECT_NAME=dd240
export DD_DJANGO_IMAGE=ghcr.io/abralock/repo-scan-defectdojo:6.1.0-r7
export DD_NGINX_IMAGE=ghcr.io/abralock/repo-scan-defectdojo-nginx:6.1.0-r7
make up migrate defectdojo-up defectdojo-check-worker defectdojo-seed sync-full rbac verify
make defectdojo-down down                       # when done; the dd240_* volumes stay until you `docker volume rm` them
unset COMPOSE_PROJECT_NAME DD_DJANGO_IMAGE DD_NGINX_IMAGE
```

Load or pull the two images first: compose would otherwise try to **build** 3.6 under the 2.40 names. CI does the same in
the job `sync-defectdojo-2-40`. Keycloak sign-in does not exist in the 2.40 images.

### Upgrade to the release with the `source` column

The table `security.defectdojo_findings` gets a column `source` and the view exposes it. In this order:

1. `make migrate` (idempotent; `ALTER TABLE ... ADD COLUMN IF NOT EXISTS source`, then recreates the view). Existing
   rows read `source = ''`.
2. `make rbac-prod` (or, without the script, the dataset's **Sync columns from source** plus the steps in
   `docs/MANUAL_SETUP.md`): the dataset picks up the column, the dashboard gets the Source filter and column.
3. Copy the new `airflow/dags/` into the Airflow DAG folder.
4. Give every repo its source system (§5 "DefectDojo sync": the Engagement `gitlab` or `azure` in a Product
   `<suite>:<repo>`, or the earlier Engagement names `gitlab:<repo>` / `azure:<repo>`): rename in DefectDojo and change
   the import pipelines to the same names. The next full sync fills `source` (and the new `repo` names) for every
   finding; a rename does not reach the 15-minute sync.

The order of 1 and 3 is not critical: the old DAG writes to the new table (`source` defaults to `''`), and the new
DAG writes to an unmigrated table without error, because ClickHouse 25.8 skips unknown JSON fields by default
(`input_format_skip_unknown_fields = 1`); `source` is then lost until `make migrate` and the next full sync.

### Upgrade to the release with the `<suite>:<repo>` layout

The sync now also reads Product = `<suite>:<repo>` with the Engagement = source system (§5 "DefectDojo sync"). No
migration, no new variable, no `make rbac-prod`: the table, the view and the dashboard are unchanged.

- **Copy the new `airflow/dags/` into the Airflow DAG folder before the pipelines use the new names.** The older sync
  shows such a repo as `gitlab` (the Engagement name) with an empty source.
- Data in the earlier layout (Engagements `gitlab:<repo>`) is read as before, also next to the new layout in the same
  DefectDojo. Converting it is optional (§5 "DefectDojo sync", "Existing repos").
- **Test machines:** `make defectdojo-seed` now creates the new layout and **stops** on a DefectDojo that holds an
  earlier seed's Products (`this DefectDojo holds demo data of an earlier seed layout`), because seeding next to them
  would double the findings. Either keep that DefectDojo as it is and do not reseed, or start an empty one:
  `make defectdojo-down`, `docker volume rm repo-scan-dashboard_dd36_postgres repo-scan-dashboard_dd36_media`
  (this deletes the test DefectDojo's data), then `make defectdojo-up defectdojo-seed sync-full`.

### Upgrade from v6.1.0-r1 / v6.1.0-r2 (their ClickHouse volume cannot be reused)

v6.1.0-r1 and v6.1.0-r2 shipped **ClickHouse 26.11** by mistake; the release after v6.1.0-r2 runs **25.8 LTS**
again. ClickHouse does not support downgrades, and this was tested: a volume written by the r2 image (26.11.10.7)
makes 25.8.33.6 **exit at startup** (exit code 210, `Unknown setting 'map_serialization_version' ... Cannot attach
table system.metric_log`). Forcing it (removing the `system` tables) lets 25.8 start, but every data part of
`security.product_suites` and `security.defectdojo_findings` is detached as `broken-on-start` (`Unknown version of
serialization infos`): the tables come up **empty**. So never start the new release on the old volume. The safe
path is a fresh volume; the findings are reproducible from DefectDojo, only the mapping (and any old scanner rows)
must be carried over:

```bash
# 1. Still on r1/r2 (ClickHouse 26.11): export what DefectDojo cannot rebuild
CHC='clickhouse client -u "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD"'
docker compose exec -T clickhouse sh -c "$CHC -q 'SELECT division, product_suite FROM security.product_suites FORMAT TSV'" > product_suites.tsv
docker compose exec -T clickhouse sh -c "$CHC -q 'SELECT * FROM security.repo_scan_results FORMAT Native'" > repo_scan_results_legacy.native  # optional: old scanner rows
# 2. Back up the old volume (only usable with ClickHouse 26.11), then remove it
docker compose stop clickhouse
docker run --rm -v repo-scan-dashboard_clickhouse_data:/v -v "$PWD":/b alpine tar czf /b/clickhouse_data-26.11.tgz -C /v .
docker compose rm -sf clickhouse && docker volume rm repo-scan-dashboard_clickhouse_data
# 3. New release, new .env variables (above); remove or replace clickhouse/initdb/02_seed.sql (demo mapping)
docker compose up -d --wait        # fresh volume: initdb creates the DefectDojo layout and both users
docker compose exec -T clickhouse sh -c "$CHC -q 'INSERT INTO security.product_suites (division, product_suite) FORMAT TSV'" < product_suites.tsv
make rbac-prod && make sync-full && make verify
```

`product_suite` values must equal the DefectDojo Product Type names (§ DefectDojo sync): fix the TSV first if your
old suite names differ. The old scanner rows are not in DefectDojo; if you need them, create
`security.repo_scan_results_legacy` with the r1/r2 `clickhouse/initdb/01_schema.sh` table definition and load the
Native file into it. It has **no RLS**: never create a Superset dataset on it (§4.4).

### Set up access by hand (no scripts)

On a Superset where `setup_rbac.py` cannot be run (e.g. an existing production
instance), follow `docs/MANUAL_SETUP.md` (in the image: `/app/docs/docs/MANUAL_SETUP.md`).
It creates exactly the roles and rules of §4 through the web UI, with test steps.

### Onboard a person

Settings → List Users → + → roles **`Gamma`, `Scan_Reader`, `Div_<their division>`**.
Leadership: `Gamma`, `Scan_Reader`, `Sec_Leadership`.

### Add a division

1. `rbac.yaml` → `divisions:` add `newdiv: Div_NewDiv`.
2. Insert `security.product_suites` rows for the new division's suites (`division = 'newdiv'`, `product_suite` =
   the DefectDojo Product Type name, exactly). The next incremental sync moves those suites' findings to the new
   division. Never write to `security.defectdojo_findings` yourself: the sync is its only writer.
3. `make rbac-prod` (creates the role + `division_newdiv` rule), then add the role to the dashboard (the script does this).
4. `make verify` in staging.

### Restrict someone to specific product suites

`rbac.yaml` → `suite_roles:` add `Suite_Retail_Loyalty: [loyalty]`, run `make rbac-prod`,
give the user their `Div_*` role **and** the suite role.

### DefectDojo sync (replaces "connect scanner data")

Nothing writes to ClickHouse directly any more: all findings come from DefectDojo.
The sync is the only writer of `security.defectdojo_findings` (user `dd_sync`).

**Layout in DefectDojo the sync expects:** Product Type (= product suite) → Product (= one repo, named
`<suite>:<repo>`) → Engagement (= the source system, `gitlab` or `azure`) → Test (type = defect type) → Finding.
Division is **not** in DefectDojo: it is looked up from the product suite in `security.product_suites`.

**Repo and source (`repo`, `source` columns).** One Product per repo, for example `gateway:billing-api` in the Product
Type `gateway`. Each source system that holds the repo is one Engagement of that Product, named after the system:

| Product name | Engagement name | `repo` | `source` |
|---|---|---|---|
| `gateway:billing-api` | `gitlab` | `billing-api` | `gitlab` |
| `gateway:billing-api` | `azure` or `azure-devops` | `billing-api` | `azure-devops` |
| any | anything else | the Engagement name | see "Earlier layout" below |

- The Engagement name is compared whole; case and spaces around it are ignored. Only the names in the table count
  (`SOURCE_PREFIXES` in `airflow/dags/dd_sync/transform.py`; add a line there for another system). A typo such as
  `gitlb` is read the earlier way: the dashboard shows a repo called `gitlb` with an empty source.
- `repo` is the Product name after the **first** colon (`gateway:group/billing-api` → `group/billing-api`); a Product
  name without a colon, or with nothing after it, is used whole. The `product` column keeps the full Product name.
- **The suite in the Product name is only a label.** Suite and division always come from the Product Type. Product
  names are unique across DefectDojo, so the suite in front lets two suites have a repo of the same name. After moving
  a Product to another Product Type, rename it too.
- The same repo in GitLab and in Azure DevOps is two Engagements of one Product: same `repo`, two `source` values,
  and findings and false-positive decisions that never mix.
- **Duplicates: set `deduplication_on_engagement=true`.** It matters when duplicate detection is on in DefectDojo (System
  Settings → *Deduplicate findings*; **off** by default). DefectDojo then compares across the whole Product and marks
  the second copy as a duplicate, and the sync removes duplicates from the dashboard: a finding that exists in both
  source systems is shown for one of them only. With the setting it compares inside the Engagement only. Tested by hand
  on 3.6.201 and 2.40.3 with the same report imported into `gitlab` and `azure` (3 + 3 findings): detection off, no
  duplicates; on, 3 duplicates; on with the setting, none. The import API stores it when it creates the Engagement; on an
  existing one set it on Edit Engagement or with `PATCH /api/v2/engagements/<id>/` and
  `{"deduplication_on_engagement": true}`.
- **Renaming a Product or an Engagement does not move `last_status_update`**, so the incremental sync does not pick
  it up; the next full sync (daily) rewrites every row.
- The finding API does not return the Engagement's `source_code_management_uri`, so that field cannot be used; set
  it to the repo URL anyway, for people reading DefectDojo.
- The dashboard shows `source` in "Findings to review" and "Top repositories (open)" and has a **Source** filter. The
  demo seed creates this layout, with one Engagement (`gitlab` or `azure`, fixed per repo) in every Product. Flow
  diagrams and screenshots: `docs/REPO_SOURCE.md`.

**Earlier layout (still read).** Product = product, Engagement = repo. Every Engagement whose name is not a source
system is read this way: `repo` is the Engagement name, and `source` comes from its prefix (case-insensitive):

| Engagement name | `source` |
|---|---|
| `gitlab:...` | `gitlab` |
| `azure:...` or `azure-devops:...` | `azure-devops` |
| no prefix, or another prefix | the finding's `scm:<name>` tag, else `''` |

The tag is set at import with `tags=scm:gitlab` and `apply_tags_to_findings=true`; it is lower-cased, and several
different ones are sorted and comma-joined (`azure-devops,gitlab`) so the conflict is visible. Both layouts can live in
one DefectDojo.

**Import from a pipeline.** `product_name` is `<suite>:<repo>` and `engagement_name` the source system. Use
`reimport-scan` for pipelines that run on every build (it updates the same Test and closes findings that are gone;
`import-scan` adds a new Test each run). `auto_create_context=true` creates the Product Type, Product and Engagement
on the first run. `product_type_name` must equal a `product_suite` in `security.product_suites` (otherwise only
`Admin`/`Sec_Leadership` see the findings). `source_code_management_uri` is stored only when the Engagement is
created; later imports do not change it. The fields are the same in DefectDojo 2.40.3 (the corporate version) and 3.6.201
(`dojo/api_v2/serializers.py`, `dojo/importers/auto_create_context.py`).

GitLab CI (`CI_PROJECT_NAME`, `CI_PROJECT_URL` are GitLab's predefined variables; for the path form use
`gateway:$CI_PROJECT_PATH`):

```yaml
defectdojo-upload:
  script:
    - >
      curl -sSf -X POST "$DD_URL/api/v2/reimport-scan/"
      -H "Authorization: Token $DD_API_TOKEN"
      -F scan_type="Trivy Scan"
      -F file=@trivy.json
      -F product_type_name="gateway"
      -F product_name="gateway:$CI_PROJECT_NAME"
      -F engagement_name="gitlab"
      -F deduplication_on_engagement=true
      -F source_code_management_uri="$CI_PROJECT_URL"
      -F auto_create_context=true
```

Azure DevOps Pipelines (`Build.Repository.Name`, `Build.Repository.Uri` are predefined; `DD_URL` and the secret
`DD_API_TOKEN` are pipeline variables):

```yaml
- script: |
    curl -sSf -X POST "$(DD_URL)/api/v2/reimport-scan/" \
      -H "Authorization: Token $(DD_API_TOKEN)" \
      -F scan_type="Trivy Scan" \
      -F file=@trivy.json \
      -F product_type_name="gateway" \
      -F product_name="gateway:$(Build.Repository.Name)" \
      -F engagement_name="azure" \
      -F deduplication_on_engagement=true \
      -F source_code_management_uri="$(Build.Repository.Uri)" \
      -F auto_create_context=true
```

- **Keep the names identical on every run.** DefectDojo finds the Product and the Engagement by their exact names
  (case-sensitive): `GitLab` and `gitlab` are two Engagements (both get `source = gitlab`), and a typo such as `gitlb`
  creates a new Engagement, shown as a repo `gitlb` with an empty source.
- **Existing repos in the earlier layout: converting is optional, and rename first.** For a Product that holds one
  repo: rename the Product to `<suite>:<repo>` and its Engagement to `gitlab` or `azure` (Edit, or `PATCH
  /api/v2/products/<id>/` and `/api/v2/engagements/<id>/` with `{"name": "..."}`), set `deduplication_on_engagement`
  on the Engagement, then give the pipeline the same `product_name` and `engagement_name`, then run a full sync.
  Changing the pipeline first makes the next run create a second, empty Product next to the old one. A Product that
  holds several repos needs one new Product per repo; import each repo into its own.

**Behaviour (from the code, `airflow/dags/dd_sync/sync.py`):**

| Run | Schedule | What it does |
|---|---|---|
| incremental (`defectdojo_sync_incremental`) | every 15 min | Pages `GET /api/v2/findings/?related_fields=true&o=-last_status_update`, stops at the first finding older than `max(last_status_update)` minus a **30 min overlap**, and writes only **after the whole fetch succeeded**. Empty table: runs a full sync instead. `duplicate=true` findings become tombstones. It also detects **Product moves and `product_suites` mapping changes** (compares each Product's current suite and mapped division with the stored rows) and re-fetches and rewrites that Product's findings, so a moved finding changes division **within one incremental run**. |
| full (`defectdojo_sync_full`) | daily 02:00 | Pages every finding and writes them (this also picks up severity/title edits). Then, only if every page succeeded, it tombstones findings that DefectDojo no longer returns. Before removing each one it confirms the deletion with `GET /api/v2/findings/{id}/`; a finding that still exists is kept (a WARNING reports how many). |

**Deletion guard.** If the full run saw fewer non-duplicate findings than `DD_SYNC_GUARD_RATIO` (default **0.8**) of
the live findings in ClickHouse, it raises `GuardError`, writes **no** tombstones and fails the task (CLI exit code
**2**; other errors exit 1). This stops a permission problem or outage from emptying the dashboard. Findings written
before the check stay (they are correct rows). A failed run never tombstones anything.

**Statuses** (`status` column, first match wins): `false_positive`, `out_of_scope`, `risk_accepted`, `mitigated`,
`open`, `inactive`. `severity` is lower-case (critical/high/medium/low/info).

**Airflow configuration** (no secrets in code). Copy `airflow/dags/` into the DAG folder, including the hidden
file `.airflowignore` (it contains `dd_sync/`, so Airflow never parses the package modules as DAG files, even with
`dag_discovery_safe_mode = False`; without it those modules show up as DAG import errors), and keep the `dd_sync/`
sub-package next to the DAG file. Only the standard library and `requests` are used; nothing is installed in Airflow.

| Name | Kind | Content |
|---|---|---|
| `defectdojo_api` | Connection (type HTTP) | host = DefectDojo base URL the **Airflow workers** use (include `https://`); **login empty** and password = API v2 token of the sync user (or login + password = username/password); extra `{"verify": "/path/ca.pem"}` optional; extra `"guard_ratio"` optional (deletion guard, default 0.8, must be in (0, 1]) |
| `clickhouse_scans` | Connection (type HTTP) | ClickHouse HTTP endpoint (8123, or 8443 for TLS), login `dd_sync`, its password; extra `{"verify": ...}` optional |
| `defectdojo_public_url` | Variable (optional) | base URL **managers' browsers** use, if it differs from the API host. Default: the API host. It becomes the `finding_url` of every row |

The CLI / `make sync` reads the same settings from `.env` (§7) instead of Airflow connections.

**DefectDojo service user (required).** Create a local user for the sync that sees **every** Product, and give it an API
v2 token. The API only returns what the token's user may see. What the user needs depends on the DefectDojo version:

| DefectDojo | The sync user needs | Notes |
|---|---|---|
| 2.40 (corporate) | global role **Reader, granted directly to the user** (User → Global role; not through a group) | read-only |
| 3.x open source (the test DefectDojo) | **staff status** (`is_staff`, set by a superuser on the user's edit page) | 3.x has no roles, and nothing read-only sees everything. The token of a staff user can also **edit and delete** everything: protect it accordingly |

The sync checks this with `GET /api/v2/user_profile/`: on 2.40 the `global_role` (`is_staff` does not count there), on 3.x
`user.is_staff`; a superuser counts on both. Without it: findings of Products the user cannot see (including **deleted
Products**) are never removed, and two WARNINGs are logged (see §9). A user who sees only some Product Types makes the
API return fewer findings: the guard then fails the full run.

**Mapping `product_suites`** (division of each product suite; maintained by an admin with SQL, as an admin user,
not `dd_sync`). Values must equal the DefectDojo **Product Type names exactly** (case and whitespace sensitive):

```sql
INSERT INTO security.product_suites (division, product_suite) VALUES ('payments', 'gateway'), ('payments', 'billing');
-- change a mapping (rows are not updated in place): delete, then insert
ALTER TABLE security.product_suites DELETE WHERE product_suite = 'gateway' SETTINGS mutations_sync = 2;
INSERT INTO security.product_suites (division, product_suite) VALUES ('retail', 'gateway');
```

The next incremental run moves the rows. **One suite, one division:** if a suite has rows naming two different
divisions (for example the `INSERT` ran before the `DELETE` finished), the sync fails closed: that suite's findings
get `division = ''` (only `Admin`/`Sec_Leadership` see them) and every run logs `ERROR product suite '<suite>' maps
to more than one division [...]`. Delete the wrong row; the next incremental run moves the findings. Duplicate rows
with the same division are harmless. A suite not listed gets `division = ''`: only `Admin`/`Sec_Leadership`
see it, and the run logs `WARNING unmapped product suites: {'<suite>': <count>}` (the run still succeeds). Suite RLS
rules (`product_suite IN (...)`, `suite_roles` in `rbac.yaml`) must use the same DefectDojo names.

**Existing ClickHouse (not a fresh volume).** `make migrate` runs `clickhouse/migrations/001_defectdojo.sh` (idempotent):
creates `defectdojo_findings`, the view and user `dd_sync`, and renames an old `repo_scan_results` **table** to
`repo_scan_results_legacy` (kept, never dropped; no RLS on it, see §4.4). Repoint anything that wrote to the old
table to DefectDojo **before** migrating, or its inserts fail. Needs ClickHouse 23.2+ (`ReplacingMergeTree(ver, is_deleted)`)
and a single server (a cluster needs `ON CLUSTER`/Replicated DDL and a redesigned view).

**Run the demo locally (test only).**

```bash
make up migrate defectdojo-up defectdojo-check-worker defectdojo-seed sync-full rbac verify
make sync        # incremental sync, after changing something in DefectDojo
make airflow-demo   # optional: the real DAGs in the hardened Airflow 3.4.1 (UI port AIRFLOW_PORT, default 8082)
make keycloak-up    # optional: sign in to DefectDojo with Keycloak (UI port KEYCLOAK_PORT, default 8180)
```

`make defectdojo-check-worker` pings the Celery worker (`celery --app=dojo inspect ping`) and fails if none answers: the import API creates findings in the request, so only this proves that the worker runs. `make defectdojo-up` starts the services (a second time if the first start fails: Docker can race while several
containers populate the new shared media volume, `failed to mkdir ... file exists`), then waits for the `dd-initializer` container to exit 0, then for the API (up to 900 s; the
first start takes several minutes). The DefectDojo images are **amd64-only**: slow under emulation on Apple
Silicon. `make airflow-demo` waits up to 300 s (`AIRFLOW_WAIT`) for the health body (see "The Airflow sandbox" below). `defectdojo-seed` creates 13 Product Types
(`legacy-tools` deliberately unmapped), one Product per repo (`<suite>:<repo>`, each with the Engagement `gitlab` or
`azure`), ~2,000 findings and the users `dd_sync` (staff), `payments_manager`
(authorized user of gateway/billing/fraud) and `retail_manager` (of storefront/loyalty). On a DefectDojo 2.40 the same
script gives `dd_sync` global Reader and the managers the Writer role on those Product Types. DefectDojo UI port is
`DD_PORT` (default **8080**; if busy, set `DD_PORT=8081` **and** `DD_PUBLIC_URL=http://localhost:8081` in `.env`,
because the links on the dashboard use `DD_PUBLIC_URL`; `DD_API_URL` stays `http://defectdojo-nginx:8080`, the
in-network address). `make test-integration` and `make test-keycloak` join the network `repo-scan-dashboard_default`; under
another `COMPOSE_PROJECT_NAME` add `DD_NETWORK=<project>_default`, or they reach the wrong stack. After `make reset`, if `make airflow-demo` complains about a missing network, `docker rm` the
stopped airflow container.

**Inside the air gap, option A: the whole test setup on one test machine (recommended).** Load the hardened
DefectDojo and Airflow images from the release and run exactly the local demo. No internal registry is needed:

```bash
sha256sum -c --ignore-missing SHA256SUMS         # checks only the files you downloaded (shasum -a 256 -c on macOS)
gunzip -c airgap-images-amd64.tar.gz | docker load
gunzip -c airgap-defectdojo-amd64.tar.gz | docker load   # repo-scan-defectdojo, repo-scan-defectdojo-nginx
gunzip -c airgap-airflow-amd64.tar.gz | docker load      # repo-scan-airflow (hardened Airflow 3.4.1)
# .env: IMAGE_TAG = the release whose tarballs you loaded. DD_DJANGO_IMAGE, DD_NGINX_IMAGE and AIRFLOW_IMAGE stay unset.
make up defectdojo-up defectdojo-seed sync-full rbac verify
make airflow-demo                          # optional: the real DAGs
# optional: make keycloak-up. The Keycloak image is in no tarball: see "Keycloak sign-in for DefectDojo", "Test Keycloak"
```

If `IMAGE_REGISTRY` / `IMAGE_TAG` point somewhere else, the images are pulled from there; the tags in the tarballs
must match `IMAGE_TAG`. Compose uses `IMAGE_REGISTRY` / `IMAGE_TAG` from `.env` for `airflow-demo`; the Makefile
targets `scan-airflow`, `dag-check` and `save-airflow` use the Makefile's `REGISTRY` / `TAG`, which read the same `.env`
lines. If `AIRFLOW_IMAGE` points at an image that cannot be pulled, compose tries to **build** `docker/airflow` under that
name (offline the build fails): check the override's name and registry.

**Upgrading a test machine from a release before the Airflow image:** an `.env` copied from r4/r5's `.env.example`
has `AIRFLOW_IMAGE=apache/airflow:2.10.5` (or an internal copy of it). That line silently keeps Airflow 2.10 and
the hardened image is never used: delete it, and set `IMAGE_TAG` to the release whose tarballs you loaded.

**Alternative:** use the internal registry's copies of DefectDojo instead of the
hardened images by setting `DD_DJANGO_IMAGE=registry.corp.example/defectdojo/defectdojo-django:3.6.201` and
`DD_NGINX_IMAGE=registry.corp.example/defectdojo/defectdojo-nginx:3.6.201`. They must be the official
`defectdojo/defectdojo-django` and `defectdojo/defectdojo-nginx` images or built `FROM` them (the compose file
calls their `/wait-for-it.sh` and `/entrypoint-*.sh` scripts), amd64. They have no Keycloak sign-in. For 2.40.x copies
use a separate compose project (§5 "Testing against DefectDojo 2.40"). Likewise `AIRFLOW_IMAGE` may name another
Airflow image, e.g. your corporate 2.10 or 3.x, which must be based on the official `apache/airflow` image (the
compose file relies on its entrypoint and runs `airflow standalone`).
Nothing else is pulled: DefectDojo's database and broker use `repo-scan-postgres` and `repo-scan-valkey` from the
air-gap tarball. DefectDojo (`DD_PORT`), Airflow (`AIRFLOW_PORT`) and the test Keycloak (`KEYCLOAK_PORT`) listen on
`127.0.0.1` only: open them in a browser on the test machine itself, or through an SSH tunnel
(`ssh -L 8080:localhost:8080 -L 8088:localhost:8088 <test-machine>`), so that `DD_PUBLIC_URL=http://localhost:8080`
works for the dashboard links. `make test-unit`, `make test-integration`, `make test-keycloak` and `make scan` need extra
images (`python:3.8-slim-bookworm`, `python:3.12-slim`, `aquasec/trivy`) that are not in the bundle.
Running the whole sandbox (Superset stack, DefectDojo and Airflow together) needs Docker memory headroom: an 8 GB
Docker VM ran out with two stacks running at once.

**Inside the air gap, option B: a test instance of the corporate DefectDojo.** Point `.env` (`DD_API_URL`,
`DD_PUBLIC_URL`, `DD_ADMIN_USER/PASSWORD`, `DD_SYNC_PASSWORD`, `DD_DEMO_USER_PASSWORD`) at it, then load the mock
data with the Superset image (it has Python and `requests`):

```bash
IMG=ghcr.io/abralock/superset-clickhouse:<tag>
SEED="docker run --rm --env-file .env -v $PWD/defectdojo:/s:ro --entrypoint /app/.venv/bin/python"
# internal CA for HTTPS: add  -e REQUESTS_CA_BUNDLE=/ca.pem -v /path/corp-ca.pem:/ca.pem:ro  to SEED
$SEED $IMG /s/seed.py --prefix TEST-                   # Product Types TEST-gateway, TEST-billing, ...
$SEED $IMG /s/seed.py --prefix TEST- --print-mapping   # prints the product_suites INSERT; run it in ClickHouse
make sync-full
```

`--prefix` is prepended to every Product Type name so nothing collides with real data. Never run the seed
against the production DefectDojo. Never run `make test-integration` against the corporate (test or production)
DefectDojo either: `tests/integration/test_e2e_sync.py` deletes Products and takes away the sync user's access.
The DefectDojo-mutating test modules refuse to start unless the host in `DD_API_URL` is `defectdojo-nginx`.

### Keycloak sign-in for DefectDojo

Open-source DefectDojo 3.x has **no built-in single sign-on** (3.0 moved it to the paid Pro edition). The image
`repo-scan-defectdojo` therefore contains a small add-on, the Django app `dojo_keycloak`
(`docker/defectdojo/keycloak/`, on the library `mozilla-django-oidc`). It is **off** unless `DD_KEYCLOAK_ENABLED=true`;
without it the image behaves like plain DefectDojo, except that the add-on's two (empty) tables exist. It works only with
this image, not with the upstream images and not with DefectDojo 2.40. The password form stays: local accounts (the
administrator, the sync user, pipelines) go on working, also while Keycloak is down.

**Settings.** Environment variables of **every** DefectDojo container that loads Django (uwsgi, celery worker, celery beat,
initializer). If sign-in is enabled and a required value is missing, or the mapping file or the CA bundle cannot be read,
DefectDojo refuses to start and the error (`ImproperlyConfigured`) names the variable.

| Variable | Required | Meaning |
|---|---|---|
| `DD_KEYCLOAK_ENABLED` | | `true` switches sign-in on; anything else leaves it off |
| `DD_KEYCLOAK_ISSUER` | yes | realm URL as the **browser** sees it, `https://<keycloak>/realms/<realm>`. Must equal `issuer` in `<realm URL>/.well-known/openid-configuration` |
| `DD_KEYCLOAK_INTERNAL_URL` | no | realm URL as the **DefectDojo server** reaches it, if that differs. Default: the issuer |
| `DD_KEYCLOAK_CLIENT_ID`, `DD_KEYCLOAK_CLIENT_SECRET` | yes | the confidential client |
| `DD_KEYCLOAK_GROUP_MAP` | yes | path of the mapping file inside the container (mount it read-only; readable for uid 1001) |
| `DD_KEYCLOAK_CA_BUNDLE` | no | path of a PEM file with the corporate CA, if Keycloak's certificate needs it |
| `DD_KEYCLOAK_BUTTON_TEXT` | no | default `Login with Keycloak` |

**Mapping file** (example: `keycloak/groups.yaml`). It says which Keycloak group opens which Product Types:

```yaml
staff_groups: [dojo-admins]                    # is_staff: sees, edits and deletes everything
groups:
  dojo-payments: [gateway, billing, fraud]     # Product Type names, exact
  dojo-retail:   [storefront, loyalty]
```

- It is read again at every sign-in; no restart is needed. Only these two keys are allowed. A leading `/` in a group name
  is ignored, so `/dojo-payments` and `dojo-payments` are the same group. Otherwise names must be equal: with the full
  group path on (below), a plain name matches only the top-level group, and a subgroup is written with its path:
  `parent/child`.
- At each sign-in the person's Product Type memberships and `is_staff` follow their groups. Memberships an administrator
  granted by hand are never removed. `is_superuser` is never granted.
- Removing a membership by hand does not last while one of the person's groups still gives it: the next sign-in adds it
  again. To take a Product Type away, change the person's groups or the mapping file.
- No matching group: the person can sign in and sees nothing. A Product Type name that does not exist is skipped with a
  WARNING.
- These are DefectDojo's rights only. What a person sees in Superset still depends on their Superset roles (§4): keep both
  in line.

**What to ask the Keycloak team for:**

1. An OpenID Connect client: **confidential** (client authentication on), only the **standard flow**, **PKCE `S256`**, ID
   tokens signed with **RS256** (Keycloak's default).
2. Valid redirect URL: exactly `https://<defectdojo>/oidc/callback/` (with the slash at the end).
3. A **Group Membership** mapper on the client: claim name `groups`, **Add to ID token** on, **Full group path** on.
   With the full path off, the subgroup `/team-x/dojo-admins` arrives as `dojo-admins` and matches the staff group:
   whoever may create subgroups in the realm could make themselves staff.
4. The default client scopes `profile` and `email` (they send `preferred_username`, name and email).
5. The client ID, the client secret and the realm URL, and the names of the groups.
6. A network path from the **DefectDojo server itself** to Keycloak, not only from the browsers. DefectDojo asks Keycloak
   before it sends a browser there.

**Things to get right on the DefectDojo side:**

- **TLS proxy in front of DefectDojo:** set `DD_SECURE_PROXY_SSL_HEADER=True`, and let the proxy set `X-Forwarded-Proto`.
  Otherwise the redirect URL starts with `http://` and Keycloak refuses it.
- **`DD_URL_PREFIX`** (DefectDojo below a path) must equal `url_prefix` in DefectDojo's System Settings. The redirect
  URL is then `https://<defectdojo>/<prefix>oidc/callback/`.
- **Clocks:** the clocks of Keycloak and of every DefectDojo host may differ by at most 30 seconds. Use NTP.
- **An own `local_settings.py`** replaces the one in the image. It must keep these two lines, or sign-in is off and the
  add-on's tables are missing:
  ```python
  from dojo_keycloak.conf import activate
  activate(globals())
  ```
- **Leave `DD_DJANGO_ADMIN_ENABLED` off** (the default). Django's own admin site bypasses DefectDojo's account pages: a
  superuser could give a Keycloak account a local password there, which would outlive every change in Keycloak.
- Keep at least one **local** superuser for the time when Keycloak is down.

**How accounts work:**

- The first sign-in creates an account named after `preferred_username`, without a password, and links it to the Keycloak
  user's permanent id (`issuer` + `sub`). Later sign-ins use only this link. A renamed Keycloak user keeps the account and
  its DefectDojo username.
- **`DD_KEYCLOAK_ISSUER` is part of that link, so it must be final before the first sign-in.** After a change (another host
  name, port or realm name) nobody's link is found, and everyone who signed in before is refused with "An account named ...
  already exists". Restore the old issuer. If only the server's way to Keycloak changes, change
  `DD_KEYCLOAK_INTERNAL_URL` instead.
- If an account with that username **already exists**, sign-in is **refused**. Accounts are never taken over by username
  or email.
- Name and email are refreshed at each sign-in. An email that belongs to another account is left unchanged (WARNING).
- A session ends **12 hours** after sign-in, however active it is. Local logins are not affected.
- Keycloak accounts **cannot have an API token** (tokens never expire by default and would bypass every group change).
  Pipelines and the sync use local accounts.

**Known limits:**

- A change of groups or of the mapping file takes effect at the person's next sign-in, at most 12 hours later.
- **Leaving a staff group removes staff status and the memberships the groups gave, not what the person set up while they
  were staff.** Staff can add themselves or others as members of Product Types and Products (these count as granted by
  hand and stay), and create local accounts with a password, outside Keycloak and the 12 hours. After removing someone
  from a staff group, review the memberships and the local accounts they added.
- Disabling a person in Keycloak does not end their open DefectDojo session. Deactivate the account **in DefectDojo** to
  cut it at once.
- Signing out of DefectDojo does not sign out of Keycloak: the next click on the button may sign the person in again
  without a password. How often a password is really asked is decided by the realm's SSO session length in Keycloak
  (Realm settings → Sessions), not by the 12 hours.
- Every member of a Product Type can also **edit** its findings; 3.x open source has no read-only access.
- After "Keycloak is not available" the button refuses at once for 5 more seconds before Keycloak is asked again. Each
  uwsgi process counts these seconds for itself, so answers can differ for a moment.
- **The corporate 2.40 is a separate project.** Nothing here migrates it, and its accounts cannot simply be taken over:
  existing usernames are refused by design. That project needs a way to link them, and whoever links an existing account
  must also delete its API token and make its password unusable; the add-on only stops **new** tokens.
- The add-on is ours: test it again at every DefectDojo upgrade (§8 "Bumping the DefectDojo version").

**Test Keycloak** (test only; screenshots in README.md "DefectDojo demo"). With the test DefectDojo seeded:

```bash
make keycloak-up      # Keycloak on http://localhost:8180 (KEYCLOAK_PORT); recreates DefectDojo with sign-in on
make test-keycloak    # real sign-ins, needs the image python:3.12-slim and PyPI, so not inside the air gap
make keycloak-down    # removes Keycloak; DefectDojo goes on without the button
```

- Users, all with the password `KEYCLOAK_DEMO_PASSWORD` (default `demo`): `kc_payments` (gateway, billing, fraud),
  `kc_retail` (storefront, loyalty), `kc_admin` (staff), `kc_nogroup` (sees nothing). Keycloak's own console:
  `admin` / `KEYCLOAK_ADMIN_PASSWORD` (default `admin`).
- **The image `quay.io/keycloak/keycloak:26.4` is in no release tarball.** Inside the air gap either set
  `KEYCLOAK_IMAGE=<internal registry>/keycloak/keycloak:26.4` in `.env`, or carry it over from a machine with internet:
  `docker pull --platform linux/amd64 quay.io/keycloak/keycloak:26.4`, then
  `docker save quay.io/keycloak/keycloak:26.4 | gzip > keycloak-26.4-amd64.tar.gz`, and on the test machine
  `gunzip -c keycloak-26.4-amd64.tar.gz | docker load`. We neither harden nor scan it, and it runs in development mode:
  never use it for real accounts.
- An edit of `keycloak/groups.yaml` applies at the next sign-in. An edit of `keycloak/realm.json`, `DD_PORT`,
  the passwords or the client secret needs `make keycloak-down keycloak-up`: only a new Keycloak container reads
  `realm.json`.
- `KEYCLOAK_PORT` is part of the issuer. After a change, run `make keycloak-down keycloak-up` **and** delete the `kc_*` accounts
  in the test DefectDojo (Users, as the local admin), or they are refused with "An account named ... already exists". Or
  change the port back.
- `make defectdojo-up` while Keycloak runs switches sign-in **off** again: rerun `make keycloak-up`. `make defectdojo-down`
  leaves Keycloak running: run `make keycloak-down` too.

### AI scan findings (stable IDs)

Guide: `docs/AI_FINDINGS.md`. `POST /api/v2/findings/` never compares, so an AI scan script that uses it adds every issue again
on each run. `defectdojo/ai_findings.py` (Python 3.8+, `requests`, no import from this repo, so it can be copied alone) makes an ID
from type + file + variable name, or type + method + route, and sends it as a SARIF fingerprint to `reimport-scan`. Commands:
`check` (two scan files, prints only counts), `send`, `migrate` (once; a preview without `--apply`). Tested on 2.40.3 and 3.6.201
(`tests/integration/test_ai_findings.py`). Keep these when changing it:

- **One tool name per type** (`AI <type>`). With a shared name, 2.40.3 closes the open findings of one type when another type is
  imported into the Engagement for the first time.
- **The rule name in the SARIF file** puts the ID into the description. DefectDojo accepts the ID *or* a hash of title, line, file and
  description; the hash is not renewed when a line moves. Without the name, two issues with the same words get mixed up: one is closed, or
  hidden behind the other's false positive.
- `migrate` copies a decision only when the old text names the variable, or method and route (DefectDojo stores titles in title case).
- **One finding per ID in a report.** 3.6 drops an ID that repeats, and those findings come back as new after a move.
- A re-import updates neither line, description nor severity of a known finding. `send` updates line, file and the list of places
  afterwards, never a status.
- The algorithm for SARIF is "ID or hash" by default in both versions. The generic format ignores the ID by default.
- Never print a name, path, title or server answer: the findings are corporate data and a wrong `name` may be a secret.

### Give people access in DefectDojo by hand

`docs/DEFECTDOJO_ACCESS.md` shows it with screenshots. 3.6 open source has no user groups and no roles: add people to the
Product Type's (Organization's) **Authorized Users**. 2.40: create a **Group**, add its members, give the group the role
**Writer** (can mark false positive) or **Reader** (view only) on the Product Type.

### The Airflow sandbox (`make airflow-demo`)

Test only. It runs `airflow standalone` in the hardened Airflow 3.4.1 image with `airflow/dags` mounted read-only and
the connections `defectdojo_api`, `clickhouse_scans` and the Variable `defectdojo_public_url` preset from `.env`.

- **Sign-in:** `admin` / `AIRFLOW_ADMIN_PASSWORD` (default `admin`) on http://localhost:`AIRFLOW_PORT` (default 8082).
  Airflow 3 uses the simple auth manager here; the compose command rewrites its password file from
  `AIRFLOW_ADMIN_PASSWORD` at every start (otherwise Airflow generates a random password). With an Airflow 2.10
  `AIRFLOW_IMAGE` the entrypoint creates the FAB user `admin` instead.
- **Health wait:** Airflow 3 answers `/api/v2/monitor/health` with HTTP 200 even while the scheduler is down, so
  `make airflow-demo` reads the body and waits until `metadatabase` and `scheduler` are both `"status":"healthy"`
  (up to `AIRFLOW_WAIT`, default 300 s). On a 404 (Airflow 2.10 has no `/api/v2`) it falls back to `/health`.
  "Up" does not mean the DAGs are parsed yet: the dag processor parses them shortly afterwards, so the DAGs may take a
  moment to appear in the UI.
- **Connection type:** the slim image has no HTTP provider. Creating a connection with `--conn-type http` stores it as
  `generic` with a warning. The DAG works either way: it reads host, login, password and extra only. In the corporate
  Airflow, either install `apache-airflow-providers-http` there if you want the `http` type, or use `generic`.
- **Run a task by hand:** `docker compose -f docker-compose.yml -f docker-compose.airflow.yml --profile airflow exec airflow airflow dags test defectdojo_sync_incremental`.
  CI runs this on 3.4.1 (job `build-scan-test`, after `sync-full`).

### Moving the corporate Airflow from 2.10 to 3

The DAG file `airflow/dags/defectdojo_clickhouse_sync.py` runs on both 3.4.1 and 2.10.5: it imports from `airflow.sdk`
and falls back to the 2.10 modules, and passes the Variable default positionally (the keyword differs between the
versions). `dd_sync/` is unchanged and plain Python.

What stays the same: the connections `defectdojo_api` and `clickhouse_scans` and the Variable `defectdojo_public_url`
keep their names and fields. Connections stored in the Airflow metadata DB (not only environment variables) were tested
on 3.4.1. Copy `airflow/dags/` into the new DAG folder, including `.airflowignore`.

What changes: the login. The sandbox uses Airflow 3's simple auth manager; the corporate setup is your choice (for
example the FAB auth manager provider with LDAP). Airflow 3 tasks cannot read the metadata DB directly: the DAG already
fetches connections and the Variable through the Task SDK.

Test on the sandbox first, with your own image:

```bash
make dag-check AIRFLOW_IMAGE=<their 3.x image>     # parses airflow/dags in that image, fails on warnings from our DAGs
# set AIRFLOW_IMAGE=<their 3.x image> in .env, then:
make airflow-demo
docker compose -f docker-compose.yml -f docker-compose.airflow.yml --profile airflow exec airflow airflow dags test defectdojo_sync_incremental
```

CI parse-checks the DAGs on both `ghcr.io/abralock/repo-scan-airflow` (3.4.1) and `apache/airflow:2.10.5`, and runs
the incremental task on 3.4.1 only.

### LDAP / Active Directory login (map AD groups to roles)

Not enabled by default, and **not tested in this project** (no directory was
available). The settings below are Flask-AppBuilder 5.0.2 options (the version
in Superset 6.1.0); the role logic was read from its source
(`security/manager.py` → `_ldap_calculate_user_roles`). Two steps:

1. **Driver:** the image does not include `python-ldap` (it must be compiled). In a build
   environment with internet, extend the image:
   ```dockerfile
   FROM ghcr.io/abralock/superset-clickhouse:<tag> AS build
   USER root
   RUN apt-get update && apt-get install -y --no-install-recommends gcc libldap2-dev libsasl2-dev \
    && uv pip install --python /app/.venv/bin/python python-ldap
   # then: copy /app/.venv into a clean stage and install only runtime libs
   # (libldap-2.5-0 libsasl2-2), re-run `make scan` and record any new findings.
   ```
   This adds OS packages back (`libldap`, Kerberos via SASL), which may add unfixed CVEs. Scan it.
2. **Config:** mount `superset_config_override.py` to `/app/pythonpath/`:
   ```python
   import os
   from flask_appbuilder.security.manager import AUTH_LDAP
   AUTH_TYPE = AUTH_LDAP
   AUTH_LDAP_SERVER = "ldaps://ad.corp.example:636"
   AUTH_LDAP_SEARCH = "DC=corp,DC=example"
   AUTH_LDAP_UID_FIELD = "sAMAccountName"
   AUTH_LDAP_BIND_USER = "CN=svc-superset,OU=Service,DC=corp,DC=example"
   AUTH_LDAP_BIND_PASSWORD = os.environ["LDAP_BIND_PASSWORD"]
   AUTH_LDAP_GROUP_FIELD = "memberOf"
   AUTH_USER_REGISTRATION = True
   AUTH_USER_REGISTRATION_ROLE = "Gamma"      # ALWAYS added; mapped roles are added on top.
                                              # Someone in no mapped group gets only Gamma: UI, no data.
   AUTH_ROLES_SYNC_AT_LOGIN = True            # re-evaluate roles at every login
   AUTH_ROLES_MAPPING = {
       "CN=SG-Scan-Payments,OU=Groups,DC=corp,DC=example":   ["Gamma", "Scan_Reader", "Div_Payments"],
       "CN=SG-Scan-Retail,OU=Groups,DC=corp,DC=example":     ["Gamma", "Scan_Reader", "Div_Retail"],
       "CN=SG-Scan-Enterprise,OU=Groups,DC=corp,DC=example": ["Gamma", "Scan_Reader", "Div_Enterprise"],
       "CN=SG-Scan-Platform,OU=Groups,DC=corp,DC=example":   ["Gamma", "Scan_Reader", "Div_Platform"],
       "CN=SG-Scan-Data,OU=Groups,DC=corp,DC=example":       ["Gamma", "Scan_Reader", "Div_Data"],
       "CN=SG-Scan-Leadership,OU=Groups,DC=corp,DC=example": ["Gamma", "Scan_Reader", "Sec_Leadership"],
   }
   ```
   The roles must already exist (run `setup_rbac.py` first). Mapping keys are compared
   to the user's `memberOf` values as exact strings, so copy the group DNs exactly as AD
   returns them. With sync on, removing someone from an AD group removes their division
   access at their next login. Test with one account per division before go-live.

---

## 6. Verifying access (`verify_rls.py`)

For each `demo_users` entry in `rbac.yaml` it logs in through the Superset REST API,
runs the same aggregate query a chart runs (`/api/v1/chart/data`, cache bypassed),
and compares the result with ClickHouse queried directly using that user's
`expect_where`. Any extra group is reported as `LEAK`, any missing group as `MISSING`.
Exit code 1 on any failure. CI runs it on every push.

Demo users exist only for testing. In production, run `setup_rbac.py --no-demo-users`.

---

## 7. Configuration reference (`.env`)

| Variable | Meaning |
|---|---|
| `IMAGE_REGISTRY`, `IMAGE_TAG` | where to pull the four images (and the test images: two DefectDojo, `repo-scan-airflow`) from (change to your internal mirror) |
| `DD_DJANGO_IMAGE`, `DD_NGINX_IMAGE` | test DefectDojo only. **Leave empty**: the defaults are `${IMAGE_REGISTRY}/repo-scan-defectdojo:${IMAGE_TAG}` and `.../repo-scan-defectdojo-nginx:${IMAGE_TAG}`. Set them only to use other copies (internal registry). A value left over in `.env` silently overrides the hardened images |
| `SUPERSET_SECRET_KEY` | **must** be a long random secret; never reuse the example |
| `SUPERSET_ADMIN_USER/PASSWORD/EMAIL` | initial admin |
| `METADATA_DB_*` | Postgres for Superset metadata |
| `REDIS_HOST`, `REDIS_PORT` | cache (Valkey or Redis) |
| `CLICKHOUSE_HOST/PORT` | ClickHouse HTTP endpoint (8123) |
| `CLICKHOUSE_USER/PASSWORD` | ClickHouse admin (used only by init scripts) |
| `CLICKHOUSE_SUPERSET_USER/PASSWORD` | read-only account Superset uses |
| `CLICKHOUSE_SYNC_USER/PASSWORD` | account the sync writes with (`INSERT, SELECT` on `defectdojo_findings`, `SELECT` on `product_suites`); created by the migration |
| `DD_API_URL` | DefectDojo base URL the sync calls (demo: `http://defectdojo-nginx:8080`) |
| `DD_PUBLIC_URL` | base URL managers' browsers use; becomes every `finding_url` (demo default `http://localhost:8080`) |
| `DD_API_TOKEN` | API v2 token of the sync user; if empty, `DD_SYNC_USER` + `DD_SYNC_PASSWORD` are used |
| `DD_SYNC_USER/PASSWORD` | username/password of the sync user (global Reader on DefectDojo 2.40, staff on 3.x; §5 "DefectDojo service user") |
| `DD_VERIFY` | `true` (default), `false`, or a CA bundle path for DefectDojo TLS |
| `CLICKHOUSE_SYNC_URL`, `CLICKHOUSE_VERIFY` | optional: full ClickHouse URL / TLS verify for the sync (default `http://CLICKHOUSE_HOST:CLICKHOUSE_PORT`) |
| `DD_SYNC_GUARD_RATIO` | deletion guard threshold, default `0.8`, must be in (0, 1] (0 would disable the guard: the sync refuses to start); read by the CLI / `make sync-full`; the Airflow DAGs read `guard_ratio` from the `defectdojo_api` connection extra instead; not in `.env.example` |
| `DD_PORT`, `DD_DB_PASSWORD`, `DD_SECRET_KEY`, `DD_CREDENTIAL_AES_256_KEY`, `DD_ADMIN_USER/PASSWORD`, `DD_DEMO_USER_PASSWORD` | test-only DefectDojo (`docker-compose.defectdojo.yml`, `seed.py`); not used in production |
| `KEYCLOAK_IMAGE`, `KEYCLOAK_PORT`, `KEYCLOAK_DEMO_PASSWORD`, `KEYCLOAK_ADMIN_PASSWORD`, `DD_KEYCLOAK_CLIENT_SECRET` | test-only Keycloak (`docker-compose.keycloak.yml`; defaults: `quay.io/keycloak/keycloak:26.4`, 8180, `demo`, `admin`, a development secret). The demo password and the secret must not contain double quotes, backslashes or `${...}` |
| `DD_KEYCLOAK_ENABLED`, `DD_KEYCLOAK_ISSUER` and the other `DD_KEYCLOAK_*` | **not** read from `.env`: `docker-compose.keycloak.yml` sets them for the test DefectDojo. For your own deployment of the image see §5 "Keycloak sign-in for DefectDojo" |
| `AIRFLOW_IMAGE`, `AIRFLOW_PORT`, `AIRFLOW_ADMIN_PASSWORD` | test-only Airflow (`docker-compose.airflow.yml`). `AIRFLOW_IMAGE` is empty by default: the sandbox then runs `${IMAGE_REGISTRY}/repo-scan-airflow:${IMAGE_TAG}`; set it only to test another image (e.g. `apache/airflow:2.10.5`). Also read by `make dag-check`. An old `AIRFLOW_IMAGE=apache/airflow:2.10.5` line keeps Airflow 2.10: remove it |
| `DEMO_USER_PASSWORD` | password for demo users (testing only) |
| `TALISMAN_ENABLED` | `true` to enable Superset's CSP headers (recommended behind HTTPS) |

`DD_NETWORK` is a **make** variable, not an `.env` setting: the Docker network the integration tests join (default
`repo-scan-dashboard_default`).

Feature flags set in `superset_config.py`: `DASHBOARD_RBAC` (dashboard visible only
to listed roles) and `RLS_IN_SQLLAB` (RLS also applies in SQL Lab, as a backstop).

---

## 8. Security hardening and vulnerability scanning

Goal: the images pass corporate vulnerability scanners (Trivy, Prisma, Xray, Qualys…)
with **zero fixable HIGH/CRITICAL findings**.

### What was changed and why

| Change | Reason |
|---|---|
| Superset 4.1.1 → **6.1.0** | 4.1.x has unfixed HIGH CVEs (CVE-2025-48912 RLS bypass, fixed 4.1.2; CVE-2026-23982 access-control bypass and CVE-2026-23984, fixed only in 6.0) |
| `apt-get upgrade` in the image | base image predates current Debian security fixes |
| Removed compilers, kernel/libc/libpq/libssl/ldap headers, `curl`, system Kerberos/NIS libs | build-only; were ~1,300 findings; nothing at runtime links them (`psycopg2-binary` bundles its own libpq/krb5) |
| Python packages upgraded (`requirements-security.txt`) | each line fixes listed CVEs; `cryptography` and `msgpack` exceed Superset's declared upper bounds and are covered by the end-to-end test |
| `dnspython` removed | fix requires Python ≥ 3.11 (Superset 6.1 uses 3.10). Only used for email DNS deliverability checks, disabled in `superset_config.py` and impossible offline anyway |
| `pillow` removed + one import guarded (`superset/utils/screenshot_utils.py`) | fixes require Python ≥ 3.11. Only used for **server-side** screenshots (Alerts & Reports, thumbnails), which are not enabled. In-browser "Download as image/PDF" still works. The Dockerfile asserts the exact upstream line, so a version bump fails loudly instead of silently skipping the patch |
| `setuptools` ≥ 84.2.1 | its bundled `wheel`/`jaraco.context` were vulnerable |
| ClickHouse 24.8 → **25.8 LTS** + `apt-get upgrade` | 24.8 image runs on Ubuntu 20.04 (end-of-life) |
| Redis → **Valkey 8** + `apk upgrade` | Redis ≥ 7.4 is RSAL/SSPL/AGPL-licensed, often blocked by licence policy; Valkey is BSD and protocol-compatible |
| Postgres 16 → **17-alpine** + `apk upgrade` | fewer findings than the Debian variant; all fixable ones patched |
| Postgres: `gosu` replaced by `su-exec` | upstream `gosu` is a Go binary built with an old Go toolchain (26 Go stdlib CVEs); the entrypoint is rewritten to call Alpine's `su-exec` (same `<user> <cmd>` syntax) and `gosu` is deleted |
| All images run as a **non-root user** (`superset`, `clickhouse`, `postgres`, `valkey`) | least privilege; also clears the Dockerfile misconfiguration check (Trivy DS-0002). ClickHouse needs write access to `/etc/clickhouse-server` (granted in its Dockerfile) because its entrypoint writes the admin user config |

**ClickHouse version.** The image is pinned to **25.8 LTS**: its Dockerfile holds the `clickhouse*` packages during
`apt-get upgrade` and fails the build unless `SELECT version()` starts with `25.8.`. Patch updates arrive by
rebuilding on the latest `clickhouse/clickhouse-server:25.8` base tag. The releases v6.1.0-r1 and v6.1.0-r2
shipped ClickHouse 26.11 by mistake (an unpinned upgrade); this is fixed in the release after v6.1.0-r2. Their
ClickHouse volumes cannot be opened by 25.8 (tested): see §5 "Upgrade from v6.1.0-r1 / v6.1.0-r2".

### Accepted risk: HTML in the "Findings to review" table

The table renders HTML (`allow_render_html`) so that `finding_link` is a clickable link. The setting applies to
**every** column of the table, not only the link: `title`, `product` (Product name), `repo` (from the Product or the Engagement name),
`source` (fixed values from the Engagement name, or a finding tag) and `defect_type` (Test type name) are
text that DefectDojo users with **Writer** rights (2.40), or every member of the Product Type (3.x), or scanner reports
they import control. Superset sanitises the cell HTML: scripts and event handlers (`onclick`, `onerror`, ...) are
removed, but `<a href>` links and `<img src>` images survive. So someone who can edit a Product, Engagement or
finding in DefectDojo can show a link or a remote image to every viewer of that division (phishing link, or an
image that reveals viewers' IPs to an outside host; in the air gap, only to internal hosts). Accepted because those
users are already trusted to triage the same findings, and turning rendering off would also kill the review link.
If that is not acceptable, untick **Render columns in HTML format** and show `finding_url` as plain text.

### What remains (and why it cannot be fixed now)

The Superset image (Debian 12) still reports about **24 HIGH findings with no fix
available** from Debian (status `affected` / `fix_deferred` / `will_not_fix`) in
essential packages (`util-linux`, `ncurses`, `zlib1g`, `perl-base`, `gzip`,
`libsystemd0`/`libudev1`, `libsqlite3-0`). They cannot be removed without
breaking the OS or Python's `sqlite3` module. Standard policy is to gate only on
*fixable* findings (`--ignore-unfixed`); if your policy is stricter, these need a
documented exception, or a Superset release built on a newer base.

### Sizing of the view

Every chart query aggregates the whole `defectdojo_findings` table through the view (`GROUP BY finding_id`).
Measured with `tests/perf/view_bench.sh` (reproduces it; not run in CI): **1M findings** about 0.06 s for an
aggregate chart query and 0.29 s for a raw-table query; **5M findings** 0.3-2.3 s aggregate and 2-8.5 s raw, on a
container with about 2.9 GiB ClickHouse memory, where the `GROUP BY` spills to disk. Give ClickHouse enough
memory (several GiB) for installs with millions of findings. Superset's result cache absorbs repeated views.

### How to scan (offline)

`make scan` runs Trivy (via its container) against the four production images (`scan-images`), then a
repository scan (`scan-repo`), then the two test-only DefectDojo images (`scan-defectdojo`) **only if both are present locally**; otherwise it prints
`skipped: test-only DefectDojo images not loaded (scan them with make scan-defectdojo)` and continues (a production host that loaded only
`airgap-images-amd64.tar.gz` has no DefectDojo images), then the test-only Airflow image (`scan-airflow`) **only if it is loaded locally**
(otherwise it prints `skipped: test-only Airflow image not loaded (scan it with make scan-airflow)`). Explicit `make scan-defectdojo` / `make scan-airflow` fail when an image is missing. `scan-repo` checks the repository for secrets and misconfigurations. Offline, Trivy needs a
vulnerability DB mirrored into the network (`--skip-db-update` with a pre-loaded
cache, or an internal OCI mirror of `ghcr.io/aquasecurity/trivy-db`).

CI gates every build on: `trivy image --ignore-unfixed --severity HIGH,CRITICAL --exit-code 1`. The two DefectDojo
images are gated in their own CI job (`defectdojo-images`), and the Airflow image in `airflow-image`, so a CVE published
later in a third-party base fails only that job, not the main one.

### DefectDojo images (`repo-scan-defectdojo`, `repo-scan-defectdojo-nginx`)

Test-only images, built `FROM defectdojo/defectdojo-django:3.6.201` and `defectdojo/defectdojo-nginx:3.6.201`
(`ARG DEFECTDOJO_VERSION=3.6.201` in both Dockerfiles), amd64 only. Same gate as the others
(Trivy 0.77.0, `--ignore-unfixed`, no `.trivyignore`, no allowlists). Unfixed findings remain, as in the Superset
image. Upstream `WORKDIR`, `ENTRYPOINT`, `CMD` and entrypoint scripts are unchanged, and the runtime user is uid 1001
as upstream. DefectDojo's own source files and tables are not changed. The add-on brings two tables of its own.

| Change | Reason |
|---|---|
| nginx: `apk upgrade` | only change to that image |
| django: `apt-get upgrade` + autoremove | base predates current Debian security fixes |
| `mozilla-django-oidc==5.0.2` (`docker/defectdojo/requirements-security.txt`, wheels only: the image has no compiler) | the OpenID Connect library of the add-on. It is the only package added: DefectDojo 3.6.201 needs no security pins |
| Add-on `/app/dojo_keycloak` and `/app/dojo/settings/local_settings.py` | Keycloak sign-in, off by default (§5 "Keycloak sign-in for DefectDojo"). It uses DefectDojo's extension points only: `local_settings.py`, `EXTRA_URL_PATTERNS` and the template directories |
| Build-time checks: `pip check`, `manage.py check`, `manage.py makemigrations --check --dry-run` | a broken constraint, a failing system check or a missing migration fails the build, not a test machine |
| `pip` removed (last step) | the only findings of the stock image are in libraries vendored inside pip (msgpack, setuptools, urllib3). Nothing needs pip at runtime. To add a package, change `requirements-security.txt` and rebuild |

**Unit-test gate.** `defectdojo-unittests.yml` runs DefectDojo's own suite on the hardened image and compares the failing
ids with `tests/fixtures/defectdojo-unittest-baseline-3.6.201.txt`, the ids that fail on the **upstream** image. The hardened
image **must add none** (a new id fails the job; ids that now pass are only reported). While that file is not committed,
every run also runs the suite on the upstream image and compares with that result, which takes about twice as long. It runs
on pull requests that touch the DefectDojo images or `tests/defectdojo/`, weekly (Monday 03:00 UTC, to pick up new
Debian/PyPI patches), and by hand (`workflow_dispatch`, input `record_baseline` = run on the upstream image only and upload
the baseline).

The release image does not contain the tests. `tests/defectdojo/Dockerfile.unittests` adds them, for the test run only, from
DefectDojo's source tag (checked by checksum), together with the test libraries and pip. `run_unittests.sh` runs that image
as root (the suite writes into `/app`; upstream's CI does the same) in upstream's three phases: parallel, `non-parallel`,
`transactional`. The add-on has its own tests: `tests/defectdojo/run_keycloak_tests.sh IMAGE` (CI job `defectdojo-images`).

**Bumping the DefectDojo version** (for example 3.6.201 -> 3.6.202). The build refuses to run on pins nobody reviewed:

1. Change `ARG DEFECTDOJO_VERSION` in **both** `docker/defectdojo/Dockerfile` and `docker/defectdojo-nginx/Dockerfile`,
   and the `# reviewed-for:` line in `docker/defectdojo/requirements-security.txt` (the build asserts it equals
   `DEFECTDOJO_VERSION` and `dojo.__version__`). In `tests/defectdojo/Dockerfile.unittests` change the version in the URL and
   the checksum (`curl -sL <url> | sha256sum`). Read the upstream `docker-compose.yml` of the new version for changed
   services or variables.
2. Rescan the new **upstream** image with Trivy and review the pins (raise, drop or add). Pins are installed with
   `--no-deps`, then `pip check` runs. `make scan` must give 0 fixable HIGH/CRITICAL.
3. Rerun the four test sets:
   1. DefectDojo's unit tests: the `defectdojo-unittests` workflow (opens on the PR; must add no failing id).
   2. The demo and integration tests: `make defectdojo-up defectdojo-check-worker defectdojo-seed sync-full rbac verify test-integration`
      (`test-integration` is `pytest tests/integration`; it includes `test_defectdojo_smoke.py`).
   3. The add-on: `tests/defectdojo/run_keycloak_tests.sh <image>`, and on the seeded stack
      `make keycloak-up test-keycloak keycloak-down`. Look at the login page in a browser too: the button is added to
      DefectDojo's own template.
   4. **Manual** restart check on an existing data volume (no test does this): with the **old** version running and
      seeded, `make defectdojo-down`, then `make defectdojo-up` with the new images on the same volumes. `dd-initializer` must
      exit 0. It applies the new version's migrations, which cannot be undone: an older DefectDojo no longer opens
      this volume.
4. Record a new baseline. `grep -n 3.6.201 .github/workflows/defectdojo-unittests.yml` shows every place to change. Run the
   workflow by hand with `record_baseline` = true, download the artifact `defectdojo-unittests`, commit its
   `defectdojo-unittest-baseline-<new version>.txt` to `tests/fixtures/` and delete the old file. Also update
   `docker-compose.defectdojo.yml`, `.env.example`, the Makefile and the docs that say 3.6.201.
5. The release matrix is fail-fast and includes both DefectDojo images: a fixable CVE in either blocks the **whole**
   release (including the four production images) until it is fixed (§9).

### Airflow image (`repo-scan-airflow`)

Test-only image of the sandbox, built `FROM apache/airflow:slim-${AIRFLOW_VERSION}-python3.13`
(`ARG AIRFLOW_VERSION=3.4.1` in `docker/airflow/Dockerfile`; `python3.13` is what `slim-3.4.1` points to). amd64 and
arm64. Same gate as the others (Trivy 0.77.0, `--ignore-unfixed`, no `.trivyignore`, no allowlists; `make scan-airflow`,
CI job `airflow-image`). The runtime user stays uid 50000 (`airflow`), as upstream; `WORKDIR`, `ENTRYPOINT` and `CMD`
are unchanged.

- **`apt-get upgrade`** (as root, before the pip workaround): the base is built on Docker Hardened Images (Debian 13),
  whose repository publishes package fixes between Airflow releases. Added after v6.1.0-r6, when `linux-libc-dev`
  6.12.121 (45 HIGH kernel CVEs, fixed in 6.12.122) failed the gate. So a fixable OS finding is cleared by a rebuild
  (`docker build --pull --no-cache`), like the other images.
- **The one finding of the stock image** is `setuptools 70.3.0` (CVE-2025-47273, fixed in 78.1.1). setuptools is not
  installed: Trivy reads it from the `pkg_resources` that pip vendors (`pip/_vendor/bom.cdx.json`). The CVE is in
  `setuptools.package_index`, which pip's vendored copy does not contain, so it is a version-match finding. Pinning
  setuptools does not clear it (tested: the finding stayed).
- **Fix:** the Dockerfile removes the vendored `pkg_resources` of the airflow user's pip (user site, `/home/airflow/.local`) and drops its entries from `bom.cdx.json`
  and `vendor.txt`, each step with an assert (another pip layout fails the build instead of skipping the patch), and
  purges the Debian package `python3-pip`, which carries the same copy (the build checks that only that package is
  removed). pip works normally afterwards (`pip check`, `pip list` run in the build). It breaks only if
  `_PIP_USE_IMPORTLIB_METADATA=0` is set in the environment.
- **What stays:** `/usr/share/python-wheels/pip-26.3.1-py3-none-any.whl` (package `python3-pip-whl`, required by
  python3.13, so it cannot be removed) still holds a copy of `pkg_resources`. No Python in the image imports it, and
  Trivy 0.77 does not report it (the file belongs to an OS package, and Trivy's Python analyzers do not open `.whl`
  archives). A scanner that fingerprints files inside
  archives could flag it.
- **`docker/airflow/requirements-security.txt`** has only the `# reviewed-for: 3.4.1` header and no pins: nothing needed
  upgrading. The build fails unless that value equals `AIRFLOW_VERSION` and `airflow.__version__`. If pins are added,
  they are installed with `--no-deps`, then `pip check` runs.
- **Bump procedure:** change `AIRFLOW_VERSION` (and the `python3.13` part if the new `slim-<version>` uses another
  Python), rescan the stock upstream image, review any finding and the pip workaround, set `reviewed-for` to the new
  version, rebuild, `make scan-airflow` (0 fixable), `make dag-check`, and run `make airflow-demo` plus
  `airflow dags test defectdojo_sync_incremental`.
- The release matrix builds this image too; the production tarball `airgap-images-amd64.tar.gz` keeps exactly its
  four images. The Airflow image ships in `airgap-airflow-amd64.tar.gz`.
- The release matrix is fail-fast: a new fixable CVE in `repo-scan-airflow` fails the **whole** release (no bundle is
  attached; images whose matrix jobs already finished may already be pushed, including `:latest`) and the
  `airflow-image` CI job fails. Fix it by rebuilding on a newer base / raising pins (§9).

### When you change dependencies or versions

1. Edit `requirements-security.txt` or a Dockerfile.
2. Rebuild, then `make scan`: expect **0 fixable HIGH/CRITICAL**.
3. `make reset up rbac verify`: expect `RLS verification PASSED`.
4. If you bump `SUPERSET_VERSION`, re-check §4.3 against the new source and re-check
   the pillow patch (the build fails if the import line changed).

---

## 9. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| User sees an empty dashboard | no `Div_*` role (fail-closed by design) or no `Scan_Reader` |
| User sees all divisions | they have `Sec_Leadership`/`Admin`, **or** the chart uses a dataset missing from `rbac.yaml` `datasets:` |
| Multi-division user sees nothing | a division rule lost its `division` group key |
| Dashboard not listed for a user | `DASHBOARD_RBAC`: add their role to the dashboard (`setup_rbac.py` does this for `Div_*` + `Sec_Leadership`) |
| `/api/v1/chart/<id>/data` → 400 "no query context" | charts created by script have no saved query context; open and save each chart once in the UI. The dashboard itself is unaffected |
| `superset-init` fails with `No module named 'PIL'` | the pillow import guard did not apply; check the Dockerfile patch step for the current Superset version |
| ClickHouse exits with `Permission denied` under `/etc/clickhouse-server` | the image runs as `clickhouse`; keep the `chown`/`chmod u+w` step in `docker/clickhouse/Dockerfile` |
| Dashboard empty before the first sync | the view is empty until `make sync-full` (or the full DAG) ran once; then check the user has `Div_*` |
| `ERROR product suite '<suite>' maps to more than one division [...]` | `security.product_suites` has rows for that suite naming different divisions (an `INSERT` before the `DELETE` of a mapping change). The sync fails closed: its findings get `division = ''` (only `Admin`/`Sec_Leadership` see them). Delete the wrong row (§5 "Mapping `product_suites`"); the next incremental run moves the findings |
| Dashboard does not change after a status change in DefectDojo (e.g. marked false positive) | (1) the sync has not run yet: the incremental DAG runs every 15 min (or `make sync`); (2) Superset caches chart results for **5 minutes** (`CACHE_DEFAULT_TIMEOUT = 300` in `superset_config.py`), so a chart can lag up to 5 min after the sync. Force it: dashboard **⋯ → Refresh dashboard** (or a chart's **⋯ → Force refresh**), which bypasses the cache |
| Dashboard shows fewer open findings than DefectDojo, or a finding found today is missing | the charts still have the time range `Last quarter` on `found_at` (dashboards built by `setup_rbac.py` before this fix): it hides findings first found more than about 3 months ago and, because Superset's `Last <period>` ranges end at today 00:00, findings found today. Rerun `make rbac-prod` (it rewrites the charts: no time range on the status charts, `90 days ago : now` on "Findings over time by severity"). A chart built by hand: Time range **No filter** |
| `WARNING unmapped product suites: {...}` | a DefectDojo Product Type has no row in `security.product_suites` (or differs in case/whitespace). Its findings have `division = ''`: only `Admin`/`Sec_Leadership` see them. Insert the mapping (§5); the next incremental run fixes the rows |
| Full sync fails with `GuardError` (CLI exit 2); "no tombstones written" | DefectDojo returned < `DD_SYNC_GUARD_RATIO` (80%) of the live findings: usually the sync user lost its access to every Product (global Reader on 2.40, staff on 3.x) or DefectDojo had an outage. Nothing was removed. Fix the cause and rerun; if the drop is real (mass deletion), override it for one run with `docker compose run --rm -e DD_SYNC_GUARD_RATIO=0.5 dd-sync full` (`DD_SYNC_GUARD_RATIO=0.5 make sync-full` does NOT work: compose passes only `.env` and `-e`, not your shell; the DAG reads `guard_ratio` from the `defectdojo_api` connection extra, default 0.8). The ratio must be in (0, 1] |
| WARNING `the DefectDojo sync user does not see every product; findings in products it cannot see are never tombstoned — give it global Reader (DefectDojo 2.x) or staff status (3.x)` | DefectDojo 2.40: the sync user has no **directly granted** global role (a group role does not count, staff does not either): grant global **Reader**. DefectDojo 3.x: tick staff status on the user (§5 "DefectDojo service user") |
| WARNING `N findings in products not visible to the sync user were not tombstoned — check the sync user has global Reader (DefectDojo 2.x) or staff status (3.x)` | same cause: deleted Products (and Products outside the user's Product Types) look like 404 to such a user, so their findings stay on the dashboard until fixed |
| `make airflow-demo` prints "not ready yet" with HTTP 200 | the API answers but the scheduler or metadatabase is not `healthy` yet: the wait reads the health body on purpose. Give it time (`AIRFLOW_WAIT`, default 300 s) or read the logs it prints on timeout |
| Sandbox Airflow is still 2.10 although the hardened image was loaded | an old `.env` sets `AIRFLOW_IMAGE=apache/airflow:2.10.5`; delete the line (§5 "Inside the air gap") |
| `make airflow-demo` tries to build `docker/airflow` or fails to pull | `AIRFLOW_IMAGE` (or `IMAGE_REGISTRY` / `IMAGE_TAG`) names an image that is neither local nor pullable; compose then builds `docker/airflow` under that name, which fails offline. Load `airgap-airflow-amd64.tar.gz` or fix the name |
| Airflow warns that connection type `http` is unknown / stored as `generic` | the slim image has no HTTP provider; harmless for the DAG (§5 "The Airflow sandbox") |
| Source column or filter is empty for a repo, or a repo is called `gitlb`, `main`, ... | (1) the Engagement is not named after a source system (§5 "DefectDojo sync": `gitlab`, `azure`, `azure-devops`; a typo such as `gitlb`), so it is read the earlier way: the Engagement name becomes the repo, and the source is empty unless the name has a `gitlab:` / `azure:` prefix or the finding a `scm:<name>` tag. Rename the Engagement; (2) it was renamed (or tagged) after the finding was synced: a rename does not move `last_status_update`, so wait for the daily full sync or run `make sync-full`; (3) the Airflow DAG folder still has the older `airflow/dags/`: it shows the repo as `gitlab` with an empty source; (4) `make migrate` was not run: the column is missing (§5 "Upgrade to the release with the `source` column") |
| Repo shows the suite in front (`gateway:billing-api`) or the whole Product name | the Product's Engagement is not named after a source system (see the row above), or the Product name has no colon or nothing after it. `repo` is the Product name after the first colon only when the Engagement is `gitlab` / `azure` / `azure-devops` |
| An AI finding comes back as new after a line moved | the script creates findings with `POST /api/v2/findings/`, which never compares: use `defectdojo/ai_findings.py` (§5 "AI scan findings"). If it is used already, the ID changed: the AI wrote another `name` or `route`, or the file was renamed. Compare two scans with its `check` command |
| A finding that exists in GitLab and in Azure DevOps shows for one source only | duplicate detection is on (System Settings → *Deduplicate findings*), so DefectDojo marked the other one as a duplicate (it compares across the whole Product), and the sync removes duplicates. Set `deduplication_on_engagement` on both Engagements (§5 "DefectDojo sync"); findings already marked stay duplicates until you reset them in DefectDojo |
| Source shows two names, e.g. `azure-devops,gitlab` | earlier layout: the Engagement has no name prefix and the finding carries two different `scm:` tags; rename the Engagement (or remove the wrong tag), then a full sync |
| GitLab and Azure DevOps findings of a same-named repo are mixed in one repo | both imports used the same `engagement_name` (and Product): use `gitlab` and `azure` (§5 "DefectDojo sync"). Findings already imported into the shared Engagement stay there; re-import each source into its own Engagement and close or delete the mixed one |
| `make defectdojo-seed` stops with `this DefectDojo holds demo data of an earlier seed layout` | the test DefectDojo was seeded before the `<suite>:<repo>` layout. Keep it and do not reseed, or start an empty one (§5 "Upgrade to the release with the `<suite>:<repo>` layout") |
| Dashboard link opens the wrong host or an unreachable one | `DD_PUBLIC_URL` / Airflow Variable `defectdojo_public_url` is wrong. Fix it and run a full sync: `finding_url` is rebuilt only for rows the sync writes, and a full run writes all of them |
| DefectDojo shows 403 "you don't have permission" after clicking a link | the manager's DefectDojo account has no access to that Product Type. 2.40: give it a role there (Writer is needed to mark false positive). 3.x: add it to the Product Type's authorized users, or, for a Keycloak account, to the right group (§5 "Keycloak sign-in for DefectDojo"). DefectDojo permissions are separate from Superset's: align them |
| "Findings to review" shows `Unknown expression identifier` | Superset 6.1 raw-mode tables do not expand calculated columns on ClickHouse (it rewrites `` `col` `` to `"col"`); the chart is built in **aggregate** mode by `setup_rbac.py`. Rerun `make rbac` |
| DefectDojo image build fails with `requirements-security.txt was reviewed for X, image is Y` | `DEFECTDOJO_VERSION` (or the base image) changed without reviewing the pins. Follow "Bumping the DefectDojo version" in §8, then set the `# reviewed-for:` line. Do not just edit the line |
| CI job `defectdojo-images` (or the release) fails with a fixable HIGH/CRITICAL in `repo-scan-defectdojo` / `-nginx` | a CVE published after the last build. Run `make build scan-defectdojo` to see it. A Python package: add a pin with its fixed version to `docker/defectdojo/requirements-security.txt`. nginx/Debian packages are fixed by rebuilding (a local rebuild needs `docker build --pull --no-cache`, otherwise the cached apt/apk upgrade layers keep the old packages). Then rerun the test sets (§8 "Bumping the DefectDojo version", step 3). The release matrix is fail-fast: until fixed, the release fails and no bundle is attached; images whose matrix jobs already finished may already be pushed (including `:latest`), not only DefectDojo ones. Only the `defectdojo-images` job fails in CI; the main job does not scan these images |
| CI job `airflow-image` (or the release) fails with a fixable HIGH/CRITICAL in `repo-scan-airflow` | a CVE published after the last build. Run `make build scan-airflow` to see it, rebuild on a newer `apache/airflow:slim-<version>` base (`docker build --pull --no-cache`) or add pins to `docker/airflow/requirements-security.txt` (§8 "Airflow image"). The release matrix is fail-fast: until fixed, the release fails and no bundle is attached; images whose matrix jobs already finished may already be pushed (including `:latest`). Only the `airflow-image` job fails in CI |
| Test DefectDojo runs unhardened images (Docker Hub names in `docker compose ... config`) | `DD_DJANGO_IMAGE` / `DD_NGINX_IMAGE` set in an old `.env` (copied from v6.1.0-r4). Delete or comment them (§5 upgrade note) |
| Login page: "Keycloak is not available, try again or use a local login" | the **DefectDojo server** cannot reach Keycloak (nothing answers within about 4 s, a 5xx, or a TLS error), even if your browser can. The log line `Keycloak sign-in refused:` names the error type. Check DNS, firewall and proxy from the uwsgi container, `DD_KEYCLOAK_INTERNAL_URL`, and `DD_KEYCLOAK_CA_BUNDLE` for `SSLError`. Local logins work meanwhile |
| Login page: "Sign-in failed, please try again" | Keycloak answered, but the sign-in was not accepted. The log line `Keycloak sign-in refused:` says why: HTTP status 400/401 = wrong client secret or client; `another issuer` = `DD_KEYCLOAK_ISSUER` differs from the realm's `issuer`; `InvalidAudienceError` or `(azp)` = wrong client ID; `ImmatureSignatureError` or `ExpiredSignatureError` = clocks differ by more than 30 s (NTP) |
| Login page: "Sign-in expired, please try again" | the browser came back without the session it started with: an old tab, the back button, a second click, or DefectDojo opened under another host name than the redirect URL. Start again from the login page |
| Login page: "An account named "..." already exists in DefectDojo. Ask an administrator." | **Many people at once, who could sign in before:** the issuer changed (`DD_KEYCLOAK_ISSUER`; test setup: `KEYCLOAK_PORT`). Restore the old issuer; do **not** rename or delete accounts (only the test `kc_*` accounts may be deleted, §5). **One person:** by design, a Keycloak user never takes over an existing account (§5). Rename the existing DefectDojo account, or delete it if nobody needs it; the next sign-in creates a new one. It also appears when a Keycloak user was deleted and created again: the new one has another id |
| Login page: "Your DefectDojo account is deactivated. Ask an administrator." | the linked DefectDojo account is not active. Activate it on the user's edit page if the person may come back |
| Login page: "Keycloak did not send a usable username. Ask an administrator." | the ID token has no `preferred_username`, or it holds characters or a length DefectDojo does not allow. Check the client scope `profile` in Keycloak |
| Login page: "Sign-in with Keycloak is not configured correctly. Ask an administrator or use a local login." | the mapping file (`DD_KEYCLOAK_GROUP_MAP`) became unreadable or invalid after the start. The log line `the group map is broken:` names the mistake. Fix the file; no restart needed |
| "Accounts that sign in with Keycloak cannot have an API token", or "you don't have permission" on the API key page | by design (§5). Use a local account for scripts. An administrator who ticks "Reset API token" on a Keycloak account gets the same refusal; the other changes of that form are saved |
| Keycloak shows "Invalid parameter: redirect_uri" | the redirect URL is not registered for the client. Behind a TLS proxy, `http://` instead of `https://` in it means `DD_SECURE_PROXY_SSL_HEADER=True` is missing. Test Keycloak: `DD_PORT` changed after Keycloak was created, run `make keycloak-down keycloak-up` |
| A Keycloak user signs in and sees no Product Types | no group of theirs is in the mapping file (a subgroup needs its path, `parent/child`), or the log says `has no 'groups' list` (the Group Membership mapper is missing or not added to the ID token) or `names Product Type '...', which does not exist` (names must match exactly). After a fix the person must sign in again |
| DefectDojo does not start: `ImproperlyConfigured: DD_KEYCLOAK_...` | sign-in is enabled and that setting is missing or its file cannot be read or is invalid; the message names it (§5) |
| No "Login with Keycloak" button | `DD_KEYCLOAK_ENABLED` is not `true` in the uwsgi container, an own `local_settings.py` lacks the two lines (§5), or the image is not ours (upstream or 2.40). Test setup: `make defectdojo-up` switched it off, run `make keycloak-up` |
| ClickHouse init did not run | init scripts run only on an **empty** data volume; `make reset` (destroys data) or apply the SQL manually |
| `ACCESS_DENIED` writing from Superset | expected: `superset_ro` is read-only |
| Charts slow | every query aggregates the whole table through the view (the key is `finding_id` only, by design, §4.4): see "Sizing of the view" in §8 (give ClickHouse several GiB of memory for millions of findings); do not change the key or add `division` to it |

---

## 10. Rules for AI agents changing this project

- Treat §4.4 as hard constraints. If a request conflicts with them, explain the conflict instead of complying silently.
- Change access through `rbac.yaml` + `setup_rbac.py`, not by hand-editing roles in the UI (the script is the source of truth and is re-run).
- Never commit `.env`, passwords, or real user lists. `rbac.yaml` demo users are for testing only.
- Never re-add removed packages (pillow, dnspython, curl, compilers) without re-running the scan and recording the reason here.
- Every change ends with: `make scan` (0 fixable HIGH/CRITICAL) and `make verify` (PASSED).
- Keep this file current. If you learn something about the environment, add it to §5 or §9.
