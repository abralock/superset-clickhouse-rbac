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

## Security note for Superset 4.1.x

Superset **4.1.1 has CVE-2025-48912** (RLS bypass through SQL injection, fixed in
4.1.2) and two further HIGH CVEs fixed only in 6.0. These steps work on 4.1.x, but
plan the upgrade to this project's 6.1 image. The rules created here are kept by
the upgrade (`superset db upgrade`), so you won't need to redo this guide.
**Back up the metadata database before upgrading.**
