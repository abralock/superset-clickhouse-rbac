# Repo Scan Dashboard — Superset 4.1.1 + ClickHouse with division RLS

Superset dashboard over repository scan findings stored in ClickHouse. Each of the
5 divisions only sees the product suites it owns, enforced with Superset
**Row Level Security**, and verified end to end by `make verify`.

```
 scanners ─► ClickHouse (security.repo_scan_results)
                 ▲  read-only user superset_ro
                 │
           Superset 4.1.1 ──► RLS adds  WHERE (1=0 OR division='payments') ...
                 │                    per logged-in user's roles
           Postgres (metadata) · Redis (cache)
```

## Quick start (local)

```bash
make up       # builds the image, starts everything on http://localhost:8088
make rbac     # database, dataset, roles, RLS filters, dashboard, demo users
make verify   # logs in as every demo user and checks the rows they get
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

## How the access model works

All configuration lives in [`superset/rbac.yaml`](superset/rbac.yaml) and is applied by
[`superset/setup_rbac.py`](superset/setup_rbac.py) (idempotent: safe to re-run).

| Piece | Purpose |
|---|---|
| `Gamma` | Built-in read-only UI role, no SQL Lab |
| `Scan_Reader` | `datasource_access` on the scan dataset(s) |
| `Div_<X>` | No permissions; only identifies the division for RLS |
| `Sec_Leadership`, `Admin` | Excluded from the deny filter, so they see all rows |

RLS filters (Settings → Row Level Security), all on group key `division`:

| Filter | Type | Roles | Clause |
|---|---|---|---|
| `deny_all_by_default` | **Base** | Admin, Sec_Leadership *(excluded)* | `1 = 0` |
| `division_payments` | Regular | Div_Payments | `division = 'payments'` |
| … one per division | Regular | Div_<X> | `division = '<x>'` |
| `suite_suite_payments_gateway` | Regular, group `suite` | Suite_Payments_Gateway | `product_suite IN ('gateway')` |

Filters with the same group key are **OR**-ed; different groups are **AND**-ed. So a
division user gets `(1=0 OR division='payments')`, while a user with no division role
gets `1=0` and sees nothing. Without the Base filter, a user you forgot to assign would
see **all** rows. Superset 4.1.1 applies RLS to Admin as well, which is why Admin is
listed as an exclusion.

**Adding a division:** add it under `divisions:` in `rbac.yaml`, then run `make rbac`.
**Onboarding a person:** give them `Gamma` + `Scan_Reader` + their `Div_<X>` role
(UI: Settings → List Users).

### Guard rails
- The ClickHouse connection is hidden from SQL Lab, and `RLS_IN_SQLLAB` is on as a backup.
- Superset connects as `superset_ro`, which has `readonly=2` and `SELECT ON security.*` only.
- Each new dataset over scan data must be added under `datasets:` in `rbac.yaml`.
  RLS is attached per dataset, so a dataset without the filters has no row restrictions.
- `DASHBOARD_RBAC` is on, so the dashboard is only listed for division and leadership roles.

## Production (air-gapped)

The image is self-contained: the ClickHouse and Postgres drivers are baked in at
build time, and nothing is downloaded at runtime.

1. Publish a GitHub release (e.g. `v4.1.1-r1`). The `release` workflow pushes
   `ghcr.io/<owner>/superset-clickhouse:{4.1.1-r1,4.1.1,latest}` (amd64 + arm64) and attaches
   `airgap-images-amd64.tar.gz`, `deploy-bundle.tar.gz` and `SHA256SUMS` to the release.
2. Copy those files across the air gap, check them with `sha256sum -c SHA256SUMS`, then
   load the images: `gunzip -c airgap-images-amd64.tar.gz | docker load`.
3. Point `.env` at your real Postgres, Redis and ClickHouse, and set real secrets.
4. `docker compose up -d superset-init superset` (skip the bundled databases if you have your own).
5. `make rbac-prod` (same as `make rbac`, without demo users).

If prod is already running Superset 4.1.1, you only need `superset/` from this repo. Run
`setup_rbac.py --no-demo-users` inside your existing Superset container with the
`CLICKHOUSE_*` env vars set.

## Layout

```
docker/superset/      Dockerfile (offline driver install), superset_config.py, bootstrap.sh
clickhouse/initdb/    schema, read-only user, synthetic demo data
superset/             rbac.yaml, setup_rbac.py, verify_rls.py
.github/workflows/    ci.yml (e2e RLS test), release.yml (ghcr.io + air-gap bundle)
```
