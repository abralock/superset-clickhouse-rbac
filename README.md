# Repo Scan Dashboard: Superset 6.1 + ClickHouse with division RLS

A Superset dashboard of repository scan findings stored in ClickHouse, for an
air-gapped corporate network. Each of the 5 divisions only sees the product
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
 scanners ─► ClickHouse (security.repo_scan_results)
                 ▲  read-only user superset_ro
                 │
           Superset 6.1 ──► RLS adds  WHERE (1=0 OR division='payments') ...
                 │                    per logged-in user's roles
           Postgres (metadata) · Valkey (cache)
```

## Images (ghcr.io, amd64 + arm64)

| Image | Based on | Runs as |
|---|---|---|
| `ghcr.io/abralock/superset-clickhouse` | apache/superset 6.1.0 + ClickHouse/Postgres drivers, hardened | `superset` |
| `ghcr.io/abralock/repo-scan-clickhouse` | ClickHouse 25.8 LTS, patched | `clickhouse` |
| `ghcr.io/abralock/repo-scan-postgres` | Postgres 17 alpine, patched | `postgres` |
| `ghcr.io/abralock/repo-scan-valkey` | Valkey 8 alpine (BSD-licensed Redis replacement), patched | `valkey` |

## Quick start (local)

```bash
make up       # start everything on http://localhost:8088 (builds images if needed)
make rbac     # database, dataset, roles, RLS rules, dashboard, demo users
make verify   # logs in as every demo user and checks the rows they get
make scan     # vulnerability + secret/misconfig gate (Trivy)
```

Admin login: `admin` / `admin`. Demo users (password `Passw0rd!`):

| User | Roles | Sees |
|---|---|---|
| `payments_user` … `data_user` | Gamma, Scan_Reader, Div_<X> | own division only |
| `multi_division_user` | + Div_Payments, Div_Retail | both divisions |
| `gateway_only_user` | + Div_Payments, Suite_Payments_Gateway | payments / gateway suite only |
| `security_lead` | + Sec_Leadership | everything |
| `unassigned_user` | Gamma, Scan_Reader only | **nothing** (fail-closed) |

Dashboard: http://localhost:8088/superset/dashboard/repo-scan-results/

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

1. Download the release assets: `airgap-images-amd64.tar.gz`, `deploy-bundle.tar.gz`, `SHA256SUMS`.
2. `sha256sum -c SHA256SUMS && gunzip -c airgap-images-amd64.tar.gz | docker load`
3. `tar xzf deploy-bundle.tar.gz && cp .env.example .env`, then set every secret.
4. Remove `clickhouse/initdb/02_seed.sql` (demo data), then run `docker compose up -d --wait`.
5. `make rbac-prod` (same as `make rbac`, without demo users).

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
clickhouse/initdb/    schema, read-only user, synthetic demo data
superset/             rbac.yaml, setup_rbac.py, verify_rls.py
.github/workflows/    ci.yml (scan gate + e2e RLS test), release.yml (ghcr.io + air-gap bundle)
```
