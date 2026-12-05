# AGENTS.md — guide for AI assistants (and humans) working on this project

This file is written for an AI assistant running **inside an air-gapped corporate
network with no internet access**. Everything needed to understand, operate and
change the project is here or in the files it points to. When this file and
your general knowledge disagree, trust this file: it was verified against the
exact versions shipped.

---

## 1. What this is

A **security dashboard of repository scan results** (SAST, SCA, secrets, IaC,
container findings) built on:

| Component | Version | Role |
|---|---|---|
| Apache Superset | **6.1.0** | Dashboards, login, role-based access, Row Level Security (RLS) |
| ClickHouse | 25.8 LTS | Stores the scan findings (`security.repo_scan_results`) |
| PostgreSQL | 17 (alpine) | Superset's own metadata DB (users, roles, dashboards, RLS rules) |
| Valkey | 8 (alpine) | Cache (Redis-compatible, BSD licence) |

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
 scanners (CI pipelines) ──INSERT──►  ClickHouse  security.repo_scan_results
                                            ▲
                                            │ SELECT only, user superset_ro (readonly=2)
                                            │
 browser ──login──► Superset 6.1 ──► builds SQL for each chart
                        │              + RLS: WHERE (1=0 OR division='payments') AND ...
                        │                   chosen from the logged-in user's roles
                        ├──► Postgres  (users, roles, RLS rules, dashboards)
                        └──► Valkey    (query/result cache; cache keys include RLS)
```

Containers (see `docker-compose.yml`):

| Service | Image | Notes |
|---|---|---|
| `superset-init` | `ghcr.io/abralock/superset-clickhouse` | One-shot: DB migrations, admin user, built-in roles (`/app/docker/bootstrap.sh`) |
| `superset` | same | Web app on port 8088 |
| `clickhouse` | `ghcr.io/abralock/repo-scan-clickhouse` | Runs `clickhouse/initdb/*` on first start (schema, read-only user, demo data) |
| `postgres` | `ghcr.io/abralock/repo-scan-postgres` | Metadata DB |
| `valkey` | `ghcr.io/abralock/repo-scan-valkey` | Cache |

In production you may already have Postgres / ClickHouse / a cache: point the
`.env` variables at them and run only `superset-init` + `superset`.

---

## 3. Where things are

Repository layout (the same files are inside the Superset image under `/app/docs/`):

```
AGENTS.md                         this file
README.md                         human quick start
docs/MANUAL_SETUP.md              step-by-step manual setup of roles + RLS in the web UI
docker-compose.yml                full stack
.env.example                      every setting; copy to .env
Makefile                          up / rbac / verify / scan / save ...
docker/superset/Dockerfile        hardened Superset image (see §8)
docker/superset/requirements-security.txt   Python drivers + CVE upgrades, with reasons
docker/superset/superset_config.py          Superset config (env-driven) + override hook
docker/superset/bootstrap.sh      db upgrade + create admin + superset init
docker/{clickhouse,postgres,valkey}/Dockerfile   patched supporting images
clickhouse/initdb/01_schema.sh    schema + read-only user (runs once on empty volume)
clickhouse/initdb/02_seed.sql     SYNTHETIC demo data — do not use in production
superset/rbac.yaml                *** the access model: divisions, roles, users ***
superset/setup_rbac.py            applies rbac.yaml to Superset (idempotent)
superset/verify_rls.py            proves each user sees exactly the right rows
.github/workflows/ci.yml          build + vulnerability gate + end-to-end RLS test
.github/workflows/release.yml     publishes images to ghcr.io + air-gap bundle
```

Inside the Superset image:

| Path | Content |
|---|---|
| `/app/pythonpath/superset_config.py` | active config |
| `/app/pythonpath/superset_config_override.py` | **optional, you mount it**: site settings (LDAP, CSP…) |
| `/app/rbac/` | `rbac.yaml`, `setup_rbac.py`, `verify_rls.py` (compose mounts `./superset` over it) |
| `/app/docs/` | copy of this repository's docs and deploy files |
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
- After any access change, run `make verify` (or `verify_rls.py`). It must print `RLS verification PASSED`.

---

## 5. Common tasks

All `make` targets run from the repo root with the stack up. Without `make`,
use the `docker compose exec ...` command shown in the `Makefile`.

### First deployment (air-gapped)

1. Transfer the release files `airgap-images-amd64.tar.gz`, `deploy-bundle.tar.gz`, `SHA256SUMS`.
2. `sha256sum -c SHA256SUMS`
3. `gunzip -c airgap-images-amd64.tar.gz | docker load`
   (or mirror the `ghcr.io/abralock/*` images into the internal registry and set `IMAGE_REGISTRY` in `.env`)
4. `tar xzf deploy-bundle.tar.gz && cp .env.example .env`, then set **every** password and
   `SUPERSET_SECRET_KEY` (`openssl rand -base64 42`).
5. Production: **remove `clickhouse/initdb/02_seed.sql`** (synthetic demo data) before the first ClickHouse start.
6. `docker compose up -d --wait`
7. Apply the access model **without demo users**: `make rbac-prod`
8. Create real users (§ onboarding) or configure LDAP (§ LDAP), then test with one user per division.

### Upgrade an existing Superset 4.1.x production instance

1. **Back up the Postgres metadata DB** (`pg_dump`). Migrations are one-way.
2. Point `.env` at the existing metadata DB, then run `docker compose up superset-init` (runs `superset db upgrade`).
3. Start `superset`, then run `setup_rbac.py --no-demo-users` (idempotent; it updates rules in place).
4. Run `verify_rls.py` against a staging copy with demo users, or test manually with real accounts.

### Set up access by hand (no scripts)

On a Superset where `setup_rbac.py` cannot be run (e.g. an existing production
instance), follow `docs/MANUAL_SETUP.md` (in the image: `/app/docs/docs/MANUAL_SETUP.md`).
It creates exactly the roles and rules of §4 through the web UI, with test steps.

### Onboard a person

Settings → List Users → + → roles **`Gamma`, `Scan_Reader`, `Div_<their division>`**.
Leadership: `Gamma`, `Scan_Reader`, `Sec_Leadership`.

### Add a division

1. `rbac.yaml` → `divisions:` add `newdiv: Div_NewDiv`.
2. Ensure ClickHouse rows use `division = 'newdiv'` (and `security.product_suites` lists its suites).
3. `make rbac-prod` (creates the role + `division_newdiv` rule), then add the role to the dashboard (the script does this).
4. `make verify` in staging.

### Restrict someone to specific product suites

`rbac.yaml` → `suite_roles:` add `Suite_Retail_Loyalty: [loyalty]`, run `make rbac-prod`,
give the user their `Div_*` role **and** the suite role.

### Connect real scanner data

Write rows into `security.repo_scan_results` (schema in `clickhouse/initdb/01_schema.sh`).
Contract:

| Column | Required | Notes |
|---|---|---|
| `scanned_at` | yes | DateTime, UTC |
| `division` | **yes** | must equal a key of `divisions:` in `rbac.yaml` |
| `product_suite` | **yes** | must belong to that division |
| `repo`, `scanner`, `severity`, `rule_id`, `file_path`, `status` | yes | free text; `severity` ∈ critical/high/medium/low/info and `status` ∈ open/fixed/suppressed are what the charts expect |

Resolve `repo → product_suite → division` **at ingest time** (keep a mapping table
such as `security.product_suites`); do not rely on query-time joins for security
columns. The ingest user needs `INSERT` on the table; `superset_ro` must stay read-only.

If you add a **new table or view** for Superset, add it under `datasets:` in
`rbac.yaml` and run `make rbac-prod`, otherwise it has no RLS (§4.4).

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
| `IMAGE_REGISTRY`, `IMAGE_TAG` | where to pull the four images from (change to your internal mirror) |
| `SUPERSET_SECRET_KEY` | **must** be a long random secret; never reuse the example |
| `SUPERSET_ADMIN_USER/PASSWORD/EMAIL` | initial admin |
| `METADATA_DB_*` | Postgres for Superset metadata |
| `REDIS_HOST`, `REDIS_PORT` | cache (Valkey or Redis) |
| `CLICKHOUSE_HOST/PORT` | ClickHouse HTTP endpoint (8123) |
| `CLICKHOUSE_USER/PASSWORD` | ClickHouse admin (used only by init scripts) |
| `CLICKHOUSE_SUPERSET_USER/PASSWORD` | read-only account Superset uses |
| `DEMO_USER_PASSWORD` | password for demo users (testing only) |
| `TALISMAN_ENABLED` | `true` to enable Superset's CSP headers (recommended behind HTTPS) |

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

### What remains (and why it cannot be fixed now)

The Superset image (Debian 12) still reports about **24 HIGH findings with no fix
available** from Debian (status `affected` / `fix_deferred` / `will_not_fix`) in
essential packages (`util-linux`, `ncurses`, `zlib1g`, `perl-base`, `gzip`,
`libsystemd0`/`libudev1`, `libsqlite3-0`). They cannot be removed without
breaking the OS or Python's `sqlite3` module. Standard policy is to gate only on
*fixable* findings (`--ignore-unfixed`); if your policy is stricter, these need a
documented exception, or a Superset release built on a newer base.

### How to scan (offline)

`make scan` runs Trivy (via its container) against all four images, plus a
repository scan for secrets and misconfigurations. Offline, Trivy needs a
vulnerability DB mirrored into the network (`--skip-db-update` with a pre-loaded
cache, or an internal OCI mirror of `ghcr.io/aquasecurity/trivy-db`).

CI gates every build on: `trivy image --ignore-unfixed --severity HIGH,CRITICAL --exit-code 1`.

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
| ClickHouse init did not run | init scripts run only on an **empty** data volume; `make reset` (destroys data) or apply the SQL manually |
| `ACCESS_DENIED` writing from Superset | expected: `superset_ro` is read-only |
| Charts slow | check `ORDER BY (division, product_suite, repo, scanned_at)` still leads with the RLS columns |

---

## 10. Rules for AI agents changing this project

- Treat §4.4 as hard constraints. If a request conflicts with them, explain the conflict instead of complying silently.
- Change access through `rbac.yaml` + `setup_rbac.py`, not by hand-editing roles in the UI (the script is the source of truth and is re-run).
- Never commit `.env`, passwords, or real user lists. `rbac.yaml` demo users are for testing only.
- Never re-add removed packages (pillow, dnspython, curl, compilers) without re-running the scan and recording the reason here.
- Every change ends with: `make scan` (0 fixable HIGH/CRITICAL) and `make verify` (PASSED).
- Keep this file current. If you learn something about the environment, add it to §5 or §9.
