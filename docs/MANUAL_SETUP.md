# Manual setup: division access (RBAC + RLS) by hand in the Superset UI

Use this guide when you **cannot run the setup scripts** (`setup_rbac.py`), for
example on an existing production Superset in the air-gapped network. Everything
is done in the Superset web UI, plus a few SQL commands in ClickHouse.

It produces exactly the same result as `make rbac-prod`, and works on
**Superset 4.1.x and 6.1.x** (differences are marked). Labels were checked
against both versions.

> Background: why it works, and the exact rules Superset follows, is in
> [AGENTS.md §4](../AGENTS.md#4-the-access-model-most-important-section).

---

## How it works (30 seconds)

```
 Person logs in ──► Superset checks their ROLES ──► RLS rules add a filter to every chart query

   Payments user    (Div_Payments)    ──►  WHERE (1=0 OR division='payments')   → only Payments
   Retail user      (Div_Retail)      ──►  WHERE (1=0 OR division='retail')     → only Retail
   Leadership       (Sec_Leadership)  ──►  no filter                            → everything
   Nobody assigned  (no Div_ role)    ──►  WHERE (1=0)                          → nothing
```

Everyone opens the **same dashboard**. Superset filters the data for whoever is logged in.

---

## Before you start

- [ ] You are logged into Superset as **Admin**.
- [ ] You can run SQL in ClickHouse as an admin user (`clickhouse-client`).
- [ ] Your scan table has `division` and `product_suite` filled on **every** row.
      Check:
      ```sql
      SELECT division, count() FROM security.repo_scan_results GROUP BY division ORDER BY division;
      ```
      Write these numbers down; you will compare against them in Step 8.
- [ ] Decide the exact division values (case-sensitive). This guide uses
      `payments`, `retail`, `enterprise`, `platform`, `data`. Replace them with yours everywhere.

---

## Step 1: ClickHouse read-only user for Superset

In `clickhouse-client`, as an admin:

```sql
CREATE USER superset_ro IDENTIFIED WITH sha256_password BY '<strong-password>'
  SETTINGS readonly = 2;
GRANT SELECT ON security.* TO superset_ro;
```

`readonly = 2` blocks writes but lets the driver send query settings. Superset
must never use a ClickHouse user that can write.

---

## Step 2: Connect Superset to ClickHouse

**Settings → Database Connections → ＋ Database**

| Field | Value |
|---|---|
| Database type | **4.1.x:** `ClickHouse Connect (Superset)` · **6.1.x:** `ClickHouse` |
| SQLAlchemy URI | `clickhousedb://superset_ro:<password>@<clickhouse-host>:8123/security` |
| Display name | `ClickHouse Scans` |

1. Click **Test connection**. It must succeed.
2. Open **Advanced → SQL Lab** and **untick "Expose database in SQL Lab"**.
3. Click **Connect**.

> **ClickHouse is not in the list?** The Python driver `clickhouse-connect` is not
> installed in your Superset image. Either use the image from this project
> (`superset-clickhouse`), or install the wheel offline into your image
> (`pip install --no-index --find-links <wheel-dir> clickhouse-connect`).

---

## Step 3: Create the dataset

**Datasets → ＋ Dataset**

| Field | Value |
|---|---|
| Database | `ClickHouse Scans` |
| Schema | `security` |
| Table | `repo_scan_results` |

Click **Create dataset** (you can close the chart editor that opens).

> Every dataset that contains scan rows needs the RLS rules from Step 5. If you
> later create another dataset (another table, or a SQL/virtual dataset) on the
> same data, add it to **all** rules in Step 5, or it will show all rows.

---

## Step 4: Create the roles

**Settings → List Roles → ＋**. Create these 7 roles:

| Role name | Permissions to add |
|---|---|
| `Scan_Reader` | `datasource access on [ClickHouse Scans].[repo_scan_results](id:N)` (pick it from the list, N is filled in for you) |
| `Div_Payments` | *(leave empty)* |
| `Div_Retail` | *(leave empty)* |
| `Div_Enterprise` | *(leave empty)* |
| `Div_Platform` | *(leave empty)* |
| `Div_Data` | *(leave empty)* |
| `Sec_Leadership` | *(leave empty)* |

The `Div_` and `Sec_Leadership` roles are **empty on purpose**. They are only
labels that the RLS rules look for. Data access comes from `Scan_Reader`.

---

## Step 5: Create the Row Level Security rules

**Settings → Row Level Security → ＋ Rule**. Create these 6 rules.
On **every** rule set **Datasets = `repo_scan_results`** and **Group key = `division`**.

| Name | Filter type | Roles | Group key | Clause |
|---|---|---|---|---|
| `deny_all_by_default` | **Base** | `Admin`, `Sec_Leadership` | `division` | `1 = 0` |
| `division_payments` | Regular | `Div_Payments` | `division` | `division = 'payments'` |
| `division_retail` | Regular | `Div_Retail` | `division` | `division = 'retail'` |
| `division_enterprise` | Regular | `Div_Enterprise` | `division` | `division = 'enterprise'` |
| `division_platform` | Regular | `Div_Platform` | `division` | `division = 'platform'` |
| `division_data` | Regular | `Div_Data` | `division` | `division = 'data'` |

### Easy to get wrong here

1. **Base filter = roles are EXCLUDED.** For the Base rule, the roles you pick are
   the ones the rule does **not** apply to (the UI says: *"For base filters, these are
   the roles that the filter DOES NOT apply to"*). So `deny_all_by_default` hides
   everything from everyone **except** Admin and Sec_Leadership.
   If you forget `Admin` here, admins will see empty charts.
2. **Group key must be identical on all 6 rules** (`division`, lowercase).
   Rules with the same group key are combined with **OR**. If one rule has no group key,
   it is combined with **AND**, and that division (and anyone in two divisions) sees nothing.
3. **Clause values must match the data exactly.** `'payments'` ≠ `'Payments'`.
4. **Admin is not automatically exempt** from RLS. That is why Admin is listed on the Base rule.

---

## Step 6: Add people

**Settings → List Users → ＋** (or edit an existing user):

| Person | Roles to give |
|---|---|
| Member of one division | `Gamma`, `Scan_Reader`, `Div_<Division>` |
| Member of two divisions | `Gamma`, `Scan_Reader`, `Div_<A>`, `Div_<B>` |
| Security leadership | `Gamma`, `Scan_Reader`, `Sec_Leadership` |

- `Gamma` = can log in and view dashboards, read-only, no SQL Lab.
- **Never** give division users `Admin`, `Alpha` or `sql_lab`: those allow raw SQL
  and editing datasets, which can get around the dashboard filters.

**Remove access:** edit the user and remove the `Div_` role (or deactivate the user).

---

## Step 7: Build the dashboard

Build charts on the `repo_scan_results` dataset and put them on **one** dashboard.
Do not make one dashboard per division: RLS filters the same dashboard for each person.

Optional, if `DASHBOARD_RBAC` is enabled in your `superset_config.py`
(it is in this project's image): open the dashboard → **⋯ → Edit properties →
Access → Roles** and add the 5 `Div_` roles and `Sec_Leadership`.

---

## Step 8: Test before announcing

Create 3 temporary users (password of your choice):

| Test user | Roles | Expected result |
|---|---|---|
| `test_payments` | `Gamma`, `Scan_Reader`, `Div_Payments` | only payments rows; the Division filter offers **1** option; total = payments count from "Before you start" |
| `test_leadership` | `Gamma`, `Scan_Reader`, `Sec_Leadership` | all divisions; total = sum of all counts |
| `test_nobody` | `Gamma`, `Scan_Reader` | **empty** charts |

Log in as each one in a **private/incognito browser window** (so your admin session
doesn't interfere). If `test_nobody` sees any data, the Base rule is wrong (Step 5).

Delete the test users when done.

---

## Changes later

| You want to… | Do this |
|---|---|
| Add a person | Step 6 |
| Add a division | Step 4: new empty role `Div_New` → Step 5: new Regular rule, group key `division`, clause `division = 'new'` → Step 6 |
| Add a new dataset on scan data | Step 3, then edit **all 6 rules** and add the dataset to each |
| Restrict someone to some product suites | New empty role, e.g. `Suite_Payments_Gateway` → new **Regular** rule, roles = that role, **group key `suite`**, clause `product_suite IN ('gateway')` → give the user their `Div_` role **and** this role |
| Give a manager everything | `Gamma`, `Scan_Reader`, `Sec_Leadership` |

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| User sees an empty dashboard | Missing `Div_` role or `Scan_Reader` (by design, no division means nothing) |
| User sees all divisions | They have `Admin`/`Sec_Leadership`, or the chart uses a dataset not attached to the rules |
| Admin sees nothing | `Admin` missing from the Base rule's roles |
| Someone in two divisions sees nothing | A rule is missing group key `division` |
| One division sees nothing | Clause value doesn't match the data (check case/spelling) |
| Dashboard not visible to a user | `DASHBOARD_RBAC` is on and their role is not in the dashboard's Access → Roles |
| ClickHouse not in the database list | Driver not installed (see Step 2 note) |

---

## Switching to DefectDojo data (Superset 4.1.x / 6.1.x by hand)

Use this on an existing Superset (Steps 1-8 above already done) when the scan findings now come from
**DefectDojo** through the sync instead of being written to ClickHouse directly. **The RLS rules, roles and
users are not touched**: the dataset keeps its name `repo_scan_results`, now pointing at a view, so every
existing rule keeps working.

### Before you start (answer all four; each one can block the switch)

- [ ] **ClickHouse version and topology.** The new table needs `ReplacingMergeTree(ver, is_deleted)`:
      ClickHouse **23.2 or newer**, and a **single server**. On a cluster you need `ON CLUSTER` DDL, Replicated
      tables, a Distributed table sharded by `finding_id`, and a redesigned view: stop here and plan that first.
      Check: `SELECT version();`
- [ ] **Existing data in `security.repo_scan_results`, and whatever writes it today.** The migration renames the
      old table to `repo_scan_results_legacy`. Decide what happens to that data: back-filled into DefectDojo,
      dropped from the dashboard (kept as `_legacy`), or kept visible through a second dataset that carries
      **every** RLS rule. **Repoint the writers to DefectDojo before the rename, or their inserts fail.**
      The `_legacy` table has no RLS: never create a Superset dataset on it without the rules.
- [ ] **Do DefectDojo Product Type names equal your current `product_suite` values?** If not, the
      `product_suites` rows (step 2) and any suite RLS clauses (`product_suite IN (...)`) must change in the
      **same window** as the switch. Otherwise division users see an empty dashboard (fail-closed, but an outage).
- [ ] **Does your Airflow allow a DAG folder with a sub-package** (`dd_sync/`)? If not, put the contents of
      `dd_sync/` next to the DAG file and fix the import in `defectdojo_clickhouse_sync.py`.
      Also needed: Airflow 2.10 or 3.x, and DefectDojo 2.40 or 3.x (API v2); the DAG uses only the standard library and `requests`.

DefectDojo vocabulary: **Product Type** = product suite, **Product** = one repo (`<suite>:<repo>`), **Engagement** = the repo's source system, **Test type** =
defect type.

### 1. Run the ClickHouse migration

From a machine with `clickhouse` (client) and the files of this project (`/app/docs/` in the Superset image has
them), as a ClickHouse admin. It is idempotent:

```bash
CLICKHOUSE_HOST=<clickhouse-host> CLICKHOUSE_USER=<admin> CLICKHOUSE_PASSWORD=<pw> \
CLICKHOUSE_SYNC_USER=dd_sync CLICKHOUSE_SYNC_PASSWORD=<new strong password> \
  bash clickhouse/migrations/001_defectdojo.sh
```

It creates `security.defectdojo_findings` (key `finding_id` only), the view `security.repo_scan_results`,
the user `dd_sync` (`INSERT, SELECT` on `defectdojo_findings`, `SELECT` on `product_suites`) and renames an
old `repo_scan_results` **table** to `repo_scan_results_legacy`. `superset_ro` (Step 1) already has `SELECT`
on `security.*`; nothing to change there.

> Never create a Superset dataset on `defectdojo_findings` or `repo_scan_results_legacy`: they carry no RLS.
> The only dataset is the view, and it must stay a `GROUP BY` view (never `FINAL`, AGENTS.md §4.4).

### 2. Add the product suite to division rows

Values must equal the DefectDojo Product Type names **exactly** (case and whitespace). As an admin:

```sql
INSERT INTO security.product_suites (division, product_suite) VALUES
    ('payments', 'gateway'), ('payments', 'billing'), ('retail', 'storefront');
```

A suite without a row gets `division = ''` and is visible only to `Admin`/`Sec_Leadership` (the sync logs
`WARNING unmapped product suites`). Change a mapping later with `ALTER TABLE security.product_suites DELETE
WHERE product_suite = '...' SETTINGS mutations_sync = 2;` then `INSERT`; the next incremental sync moves the rows.
Keep **one division per suite**: while a suite has rows naming two divisions (an `INSERT` before the `DELETE`), the
sync fails closed (its findings get `division = ''`, leadership only) and logs `ERROR product suite '...' maps to
more than one division`. Delete the wrong row to fix it.

### 3. Airflow: DAGs, connections and the DefectDojo service user

1. Copy `airflow/dags/` (`defectdojo_clickhouse_sync.py`, `dd_sync/` and the hidden file `.airflowignore`) into
   the DAG folder. `.airflowignore` lists `dd_sync/`, so Airflow never parses the package modules as DAG files
   (without it they show up as DAG import errors when `dag_discovery_safe_mode` is off).
2. In **DefectDojo**, create a service user that sees every Product:
   - **2.40:** give it the **global role Reader, granted directly to the user (not through a group)**.
   - **3.x open source** (no roles): give it **staff status** on its edit page, as a superuser. Its token can then also
     edit and delete, so protect it well.

   Create an API v2 token for it (User profile, API v2 key). It must be a local user: accounts that sign in with
   Keycloak cannot have a token. Without the global role or staff status, findings of Products the user cannot see (including deleted Products) are
   never removed from the dashboard (the sync logs two WARNINGs).
3. In **Airflow** (Admin, Connections) create:

| Name | Type | Content |
|---|---|---|
| `defectdojo_api` | HTTP | host = DefectDojo URL as the workers reach it (with `https://`); login empty; password = the API token; extra `{"verify": "/path/ca.pem"}` if you use a corporate CA; optional extra `"guard_ratio"` (deletion guard, default 0.8, in (0, 1]) |
| `clickhouse_scans` | HTTP | ClickHouse HTTP endpoint (port 8123, or 8443 with TLS), login `dd_sync`, its password |

   and, if managers open DefectDojo under a different URL than the workers use, the Variable
   `defectdojo_public_url` (Admin, Variables). It becomes the target of every link on the dashboard.
4. Unpause `defectdojo_sync_incremental` (every 15 min) and `defectdojo_sync_full` (daily 02:00).

### 4. Run the full DAG once

Trigger `defectdojo_sync_full`. When it succeeds, check in ClickHouse:

```sql
SELECT division, count() FROM security.repo_scan_results GROUP BY division ORDER BY division;
```

A `division` of `''` means unmapped suites (step 2). If the run fails with `GuardError`, nothing was removed:
see AGENTS.md §9.

### 5. Superset: dataset, calculated columns, charts

1. **Datasets**, open `repo_scan_results`, ✎ **Edit dataset**. **Columns** tab: click **Sync columns from
   source** (it picks up `finding_id`, `finding_url`, `found_at`, `status`, `product`, `defect_type`, ...).
2. Still in **Columns**, **＋ Add item** twice (calculated columns), then Save:

| Column | Type | SQL expression |
|---|---|---|
| `finding_link` | `STRING` | `concat('<a href="', finding_url, '" target="_blank">#', toString(finding_id), '</a>')` |
| `severity_rank` | `INTEGER` | `multiIf(severity='critical',1,severity='high',2,severity='medium',3,severity='low',4,5)` |

   `finding_link` is built from a URL the sync constructs (public base URL + integer id), so no scanner text
   reaches the `href`.
3. **Settings** tab of the dataset: set the **Default datetime** (main time column) to `found_at`. Save.
4. Edit or replace the charts that used the old columns: `scanner` becomes `defect_type`, `scanned_at`
   becomes `found_at`, the `status` values are now `open`, `false_positive`, `mitigated`, `risk_accepted`,
   `out_of_scope`, `inactive`. Charts or filters that used `rule_id` have no equivalent column. "Open" big
   numbers keep `status = 'open'`.
5. **Findings table.** New chart, type **Table**, dataset `repo_scan_results`, filter `status` = `open`.
   - **Query mode: Aggregate**, **Dimensions** (in this order): `finding_link`, `severity`, `title`,
     `product_suite`, `product`, `repo`, `source`, `defect_type`, `found_at`; add the metric `COUNT(*)` if the editor
     requires one. Sort by `severity_rank`, then `found_at` (ascending).
   - **Customize** tab: tick **Render columns in HTML format** (on by default). Without it the link shows as
     raw text. The cell HTML is sanitised: `<a href target title>` stays, scripts and event handlers are removed.
   - Why Aggregate and not Raw: observed on Superset 6.1.0 with ClickHouse, a Raw-mode table does not
     expand calculated columns (the query fails with `Unknown expression identifier finding_link`). Aggregate
     mode groups by every column; one row per finding remains because `finding_link` contains the id.
     4.1.x was not tested.
   - **Time range: No filter** (the default for a new chart). Any range on `found_at` hides open findings first
     found before it, and Superset's `Last <period>` ranges end at today 00:00, so findings found today would be
     missing too. Use the same for every status chart (big numbers, Top repositories); only a trend chart over
     `found_at` needs a window, and it should end at `now` (`setup_rbac.py` uses `90 days ago : now`).
   - Save it and add it to the dashboard.
6. Optional native filters: **Product** (child of Product suite), **Source** (`source`, the repo's source
   system from the Engagement name `gitlab` / `azure`; on an existing dataset first click **Sync columns from source**
   after `make migrate`) and **Defect type**. Optional big number
   "Marked false positive (last 30 days)": `COUNT(*)` with `status = 'false_positive'` and `last_status_update`
   in the last 30 days.

Known behaviour (accepted risk, AGENTS.md §8): HTML rendering applies to **every** column of the table, not only
the link. `title`, `product` (Product name), `repo` (from the Product or Engagement name), `source` (fixed values from the Engagement name, or a finding tag) and `defect_type` (Test type
name) come from DefectDojo, where users with Writer rights (2.40) or members of the Product Type (3.x), and imported scanner reports, control them. The sanitiser removes
scripts and event handlers, but `<a href>` links and `<img src>` images survive, so such a user can show a link
or a remote image to every viewer of that division. Turning rendering off would also kill the review link.

### 6. Test again

Repeat **Step 8** with the three test users, against the new data: `test_payments` sees only payments rows and
the same total as `SELECT count() FROM security.repo_scan_results WHERE division='payments'`;
`test_leadership` sees all; `test_nobody` sees nothing. Then click a link as a payments user: DefectDojo opens
the finding page; the same URL as a retail DefectDojo user shows *403 Forbidden*.

---

## Security note for Superset 4.1.x

Superset **4.1.1 has CVE-2025-48912** (RLS bypass through SQL injection, fixed in
4.1.2) and two further HIGH CVEs fixed only in 6.0. These steps work on 4.1.x, but
plan the upgrade to this project's 6.1 image. The rules created here are kept by
the upgrade (`superset db upgrade`), so you won't need to redo this guide.
**Back up the metadata database before upgrading.**
