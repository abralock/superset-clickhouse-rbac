# Repo Scan Dashboard: Superset 6.1 + ClickHouse with division RLS

A Superset dashboard of repository scan findings, for an air-gapped corporate
network. The findings live in **DefectDojo**; a sync (Airflow DAG) copies them into
ClickHouse, and every finding on the dashboard links back to its DefectDojo page,
where a manager can triage it (for example mark it false positive). Each of the 5 divisions only sees the product
suites it owns. This is enforced with Superset **Row Level Security** and
checked end to end by `make verify`.

All images are hardened to pass corporate vulnerability scanners: **0 fixable
HIGH/CRITICAL** findings in every image, checked on every build.

> **Setting up access by hand on an existing Superset (no scripts)?** Follow
> [`docs/MANUAL_SETUP.md`](docs/MANUAL_SETUP.md): step by step in the web UI.
>
> **AI assistants / operators: read [`AGENTS.md`](AGENTS.md).** It is the full,
> self-contained guide: architecture, access model, tasks, security hardening,
> troubleshooting. It is also inside the image at `/app/docs/AGENTS.md`.

```
 scanners ─► DefectDojo ──► Airflow DAG (every 15 min + nightly full) ──► ClickHouse
                                                              security.defectdojo_findings
                                          view security.repo_scan_results  ◄─ read-only user superset_ro
                                                                   │
                                     Superset 6.1 ──► RLS adds  WHERE (1=0 OR division='payments') ...
                                          │                     per logged-in user's roles
                                     Postgres (metadata) · Valkey (cache)

 Dashboard link ──► <DefectDojo>/finding/<id>  (manager marks false positive; next sync updates the dashboard)
```

## Images (ghcr.io)

The four production images are amd64 + arm64. The two DefectDojo images exist for the **test** DefectDojo only and are amd64 only. The Airflow image exists for the **test** Airflow only (amd64 + arm64).

| Image | Based on | Runs as |
|---|---|---|
| `ghcr.io/abralock/superset-clickhouse` | apache/superset 6.1.0 + ClickHouse/Postgres drivers, hardened | `superset` |
| `ghcr.io/abralock/repo-scan-clickhouse` | ClickHouse 25.8 LTS, patched | `clickhouse` |
| `ghcr.io/abralock/repo-scan-postgres` | Postgres 17 alpine, patched | `postgres` |
| `ghcr.io/abralock/repo-scan-valkey` | Valkey 8 alpine (BSD-licensed Redis replacement), patched | `valkey` |
| `ghcr.io/abralock/repo-scan-defectdojo` | **test only, amd64:** DefectDojo 3.6.201 (uwsgi, celery, initializer), OS security upgrades, optional Keycloak sign-in | uid 1001 |
| `ghcr.io/abralock/repo-scan-defectdojo-nginx` | **test only, amd64:** DefectDojo 3.6.201 nginx, patched | uid 1001 |
| `ghcr.io/abralock/repo-scan-airflow` | **test only:** Airflow 3.4.1 (slim, Python 3.13) running the sync DAGs, hardened | uid 50000 |

## Quick start (local)

```bash
make up migrate defectdojo-up defectdojo-seed sync-full rbac verify
make scan     # vulnerability + secret/misconfig gate (Trivy)
```

If the DefectDojo images of your `IMAGE_TAG` are neither loaded nor pullable, `make defectdojo-up` builds them locally, which needs internet access (slow under amd64 emulation on Apple Silicon).
Likewise, until the first release that publishes the Airflow image, `make airflow-demo` / `make build` build `docker/airflow` locally, which needs internet access.

| Target | What it does |
|---|---|
| `make up` | start Superset, ClickHouse, Postgres, Valkey on http://localhost:8088 (builds images if needed) |
| `make migrate` | apply the idempotent ClickHouse migration (a fresh volume already has it) |
| `make defectdojo-up` | **test only:** DefectDojo 3.6.201 on http://localhost:8080. Waits for the initializer, then the API: the first start takes several minutes, and the images are amd64-only (slow under emulation on Apple Silicon) |
| `make defectdojo-seed` | **test only:** ~2,000 mock findings and the users `payments_manager` / `retail_manager` (idempotent) |
| `make sync-full` | copy all findings from DefectDojo into ClickHouse (`make sync` = incremental) |
| `make rbac` | database, dataset, roles, RLS rules, dashboard, demo users |
| `make verify` | logs in as every demo user and checks the rows they get |

DefectDojo uses port 8080 by default. If it is busy, set `DD_PORT=8081` **and**
`DD_PUBLIC_URL=http://localhost:8081` in `.env` (the dashboard links use `DD_PUBLIC_URL`).
Optional: `make airflow-demo` runs the same sync as real Airflow DAGs on the hardened Airflow 3.4.1 image
(http://localhost:8082, user `admin`, password `AIRFLOW_ADMIN_PASSWORD`).

Optional: `make keycloak-up` starts a test Keycloak and adds **Login with Keycloak** to the DefectDojo login page. Sign in
as `kc_payments`, `kc_retail`, `kc_admin` or `kc_nogroup` (password `KEYCLOAK_DEMO_PASSWORD`, default `demo`); the Keycloak
group decides which Product Types the person can open. `make keycloak-down` switches it off. Open-source DefectDojo 3.x has
no single sign-on of its own, so the image contains a small add-on for it. Settings, what to ask your Keycloak team for,
and the limits: AGENTS.md §5 "Keycloak sign-in for DefectDojo".

Admin login: `admin` / `admin`. Demo users (password `Passw0rd!`):

| User | Roles | Sees |
|---|---|---|
| `payments_user` … `data_user` | Gamma, Scan_Reader, Div_<X> | own division only |
| `multi_division_user` | + Div_Payments, Div_Retail | both divisions |
| `gateway_only_user` | + Div_Payments, Suite_Payments_Gateway | payments / gateway suite only |
| `security_lead` | + Sec_Leadership | everything |
| `unassigned_user` | Gamma, Scan_Reader only | **nothing** (fail-closed) |

Dashboard: http://localhost:8088/superset/dashboard/repo-scan-results/

DefectDojo demo users (password `DD_DEMO_USER_PASSWORD`): `payments_manager` (may edit the
payments product types `gateway`, `billing`, `fraud`) and `retail_manager` (retail only).
The Superset users of the same name have the matching `Div_*` role.

## DefectDojo demo

Prerequisites: the quick start above has run, and `make keycloak-up` for the Keycloak sign-in (without it, use the
local DefectDojo user `payments_manager`).

DefectDojo 3.6 shows other names for two levels: **Organization** is the Product Type (product suite) and **Asset** is
the Product (repo). The API and these docs keep the old names.

1. **Sign in to DefectDojo** with *Login with Keycloak*, as `kc_payments` (password `demo`).
   ![DefectDojo login page with the Keycloak button](docs/images/defectdojo-36/01-login-with-keycloak.png)
   ![Keycloak sign-in form](docs/images/defectdojo-36/02-keycloak-form.png)
2. **They see only their suites**, `billing`, `fraud` and `gateway`, and in them one Product per repo, named
   `<suite>:<repo>`.
   ![The payments user's product suites](docs/images/defectdojo-36/03-payments-user-suites.png)
   ![Products named suite:repo](docs/images/defectdojo-36/04-products-suite-repo.png)
3. **Open the dashboard as `payments_manager`** (Superset login, password `Passw0rd!`). The table
   **Findings to review** lists open findings with a link per finding. Only payments rows appear.
   ![Superset dashboard before the change](docs/images/defectdojo-36/09-superset-before.png)
   ![Findings to review](docs/images/defectdojo-36/08-superset-findings-to-review.png)
4. **Click a link** (`#2001` here). DefectDojo opens at `<DD_PUBLIC_URL>/finding/<id>`.
   ![DefectDojo finding page](docs/images/defectdojo-36/10-finding.png)
5. **Mark it false positive** with a note: menu, *Close Finding*, tick *False Positive*, add the note, submit. Any
   member of the suite can do this in 3.6; on 2.40 it needs the Writer role.
   ![Close Finding form](docs/images/defectdojo-36/11-mark-false-positive.png)
   ![Finding after the change](docs/images/defectdojo-36/12-after-false-positive.png)
6. **Run `make sync`** (or wait for the 15-minute schedule) and reload the dashboard. Open findings drop
   by one (364 to 363) and **Marked false positive (last 30 days)** goes up by one (33 to 34); the finding
   leaves the table. Superset caches chart results for 5 minutes, so a chart can lag briefly
   (dashboard **⋯ → Refresh dashboard** forces fresh results).
   ![Dashboard after the sync](docs/images/defectdojo-36/13-superset-after-sync.png)
7. **As `kc_retail`, open the same finding URL** in DefectDojo: no permission. DefectDojo permissions line up with
   the Superset divisions.
   ![The retail user is refused](docs/images/defectdojo-36/14-retail-denied.png)

To set up suites, people and groups yourself, see [docs/DEFECTDOJO_ACCESS.md](docs/DEFECTDOJO_ACCESS.md).
If your own AI scan reports the same issue as new after a line moved, see [docs/AI_FINDINGS.md](docs/AI_FINDINGS.md).

(Headless screenshots of the test setup with DefectDojo 3.6.201: demo data, plus one Trivy report imported into the Product
`gateway:payments-api`, which the seed does not create. The same steps on 2.40.3, the corporate version, are in
[docs/images/defectdojo-demo](docs/images/defectdojo-demo).)

## How the data gets in

Everything comes from DefectDojo (Product Type = product suite, Product = one repo named `<suite>:<repo>`,
Engagement = the repo's source system, Test type = defect type). The sync maps each product suite to a division with `security.product_suites` (names must equal
the DefectDojo Product Type names exactly). A suite without a mapping is stored with an empty division and is
visible only to `Admin`/`Sec_Leadership`. The repo's source system is the Engagement name
(`gitlab`, `azure`; so the same repo in GitLab and Azure DevOps stays two Engagements of one Product) and shows
as the dashboard's **Source** column and filter ([flow and screenshots](docs/REPO_SOURCE.md)). Pipeline import examples (GitLab CI, Azure DevOps), Airflow
connections and the service user (global Reader on DefectDojo 2.40, staff on 3.x):
[AGENTS.md §5](AGENTS.md#5-common-tasks).

## Access model in one paragraph

Every viewer has `Gamma` (read-only UI) + `Scan_Reader` (dataset access) + their
`Div_<X>` role. A **Base** RLS rule `1 = 0` hides every row from everyone except
`Admin` and `Sec_Leadership`. Each division has a **Regular** rule such as
`division = 'payments'` in the same group (`division`). Rules in the same group are
OR-ed, so a division user gets `(1=0 OR division='payments')`, and someone with no
division role gets `1=0`, which shows nothing. Everything is declared in
[`superset/rbac.yaml`](superset/rbac.yaml) and applied by `superset/setup_rbac.py`
(idempotent). See [AGENTS.md §4](AGENTS.md#4-the-access-model-most-important-section).

## Air-gapped deployment

1. Download the release assets: `airgap-images-amd64.tar.gz`, `deploy-bundle.tar.gz`, `SHA256SUMS` (and `airgap-defectdojo-amd64.tar.gz` and `airgap-airflow-amd64.tar.gz` for a test machine, see "Testing inside the air gap first" below).
2. `sha256sum -c --ignore-missing SHA256SUMS && gunzip -c airgap-images-amd64.tar.gz | docker load`
   (`--ignore-missing` checks only the files you downloaded, because `SHA256SUMS` also lists the optional test archives; on macOS use `shasum -a 256 -c` on the files you have.)
3. `tar xzf deploy-bundle.tar.gz && cp .env.example .env`, then set every secret.
4. Replace `clickhouse/initdb/02_seed.sql` (demo `product_suites` mapping) with your real mapping, then run
   `docker compose up -d --wait`.
5. `make rbac-prod` (same as `make rbac`, without demo users).
6. Import `airflow/dags/` into your Airflow (2.10, or 3.x: AGENTS.md §5 "Moving the corporate Airflow from 2.10 to 3"),
   create the connections `defectdojo_api` and `clickhouse_scans`, run the full DAG once (AGENTS.md §5). Production
   needs no DefectDojo or Airflow images (the corporate network already runs both); `airgap-images-amd64.tar.gz` holds
   only the four production images.

**Testing inside the air gap first:** on a test machine also load the two test tarballs,
`gunzip -c airgap-defectdojo-amd64.tar.gz | docker load` (the two hardened DefectDojo images, amd64) and
`gunzip -c airgap-airflow-amd64.tar.gz | docker load` (the hardened Airflow 3.4.1 image). The sandbox needs nothing
from the internal registry; leave `AIRFLOW_IMAGE` unset. Running everything at once needs Docker memory headroom (an
8 GB Docker VM ran out with two stacks). Then run the same
`make up defectdojo-up defectdojo-seed sync-full rbac verify` as locally (AGENTS.md §5, "Inside the air gap").
Alternatively set `DD_DJANGO_IMAGE` / `DD_NGINX_IMAGE` to the internal registry's DefectDojo images, or point `.env`
at a test instance of the corporate DefectDojo and load mock data with `defectdojo/seed.py --prefix <PFX>`.

**Upgrading a test machine to DefectDojo 3.6:** it starts with an empty DefectDojo on new volumes; run
`make defectdojo-seed sync-full` again. To test against 2.40, the corporate version, use the DefectDojo images of release
6.1.0-r7. Both are described in AGENTS.md §5 "Upgrade to the release with DefectDojo 3.6".

**Upgrading a test machine from v6.1.0-r4:** its `.env` has `DD_DJANGO_IMAGE` / `DD_NGINX_IMAGE` set to the upstream
Docker Hub images, which silently override the hardened defaults. Delete or comment out both lines. Also delete an explicit `AIRFLOW_IMAGE=apache/airflow:2.10.5` (r4/r5 `.env.example`): it keeps Airflow 2.10 instead of the hardened image. Set `IMAGE_TAG` to the release whose tarballs you loaded (an old `IMAGE_TAG=6.1.0-r4` points at `repo-scan-defectdojo:6.1.0-r4`, which never existed, and compose would try to build it).

Upgrading an existing **Superset 4.1.x** instance: back up the metadata DB, then point
`.env` at it and start `superset-init` (runs the migrations). A 4.1.1 DB with these RLS
rules was migrated and re-tested on 6.1.0. See AGENTS.md §5.

## Why Superset 6.1 and not 4.1.1

4.1.x has unfixed HIGH CVEs, including **CVE-2025-48912 (RLS bypass via SQL
injection)**. The RLS behaviour used here is identical in 4.1.1 and 6.1.0 (same
source code). The full list of hardening changes and their reasons is in AGENTS.md §8.

## Layout

```
AGENTS.md             full guide for AI assistants and operators
docker/superset/      hardened Superset image, config, security requirements
docker/clickhouse|postgres|valkey/   patched supporting images (non-root)
docker/defectdojo*/   hardened DefectDojo images for the test DefectDojo (amd64), with the Keycloak sign-in add-on
docker/airflow/       hardened Airflow 3.4.1 image for the test Airflow (amd64 + arm64)
tests/defectdojo/     DefectDojo unit-test runner and baseline comparison, tests of the Keycloak add-on
clickhouse/initdb/    product_suites, read-only user, demo suite mapping
clickhouse/migrations/ idempotent DefectDojo layout (table, view, sync user)
airflow/dags/         sync DAGs + dd_sync package (also the CLI behind make sync)
defectdojo/seed.py    mock data for a (test) DefectDojo
keycloak/             realm and group mapping of the test Keycloak
docker-compose.defectdojo.yml, docker-compose.keycloak.yml, docker-compose.airflow.yml   test only (DefectDojo runs the hardened images, shipped
                      as airgap-defectdojo-amd64.tar.gz; the Airflow image as airgap-airflow-amd64.tar.gz)
superset/             rbac.yaml, setup_rbac.py, verify_rls.py
.github/workflows/    ci.yml (scan gate + e2e RLS test, Keycloak sign-in, sync against DefectDojo 2.40), defectdojo-unittests.yml, release.yml (ghcr.io + air-gap bundle)
```
