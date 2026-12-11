"""End-to-end RLS check: log in as each demo user through the Superset REST API,
run the same aggregate query Superset charts run, and compare the result with
what ClickHouse returns for that user's `expect_where` predicate.

    docker compose exec superset python /app/rbac/verify_rls.py

Exits non-zero if any user sees rows they should not (or misses rows they should).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import clickhouse_connect
import requests
import yaml

BASE = os.environ.get("SUPERSET_URL", "http://localhost:8088")
CONFIG = yaml.safe_load(Path(__file__).with_name("rbac.yaml").read_text())
PASSWORD = os.environ.get("DEMO_USER_PASSWORD", "Passw0rd!")
TABLE = CONFIG["datasets"][0]
GROUPBY = ["division", "product_suite"]


def login(username: str, password: str) -> requests.Session:
    s = requests.Session()
    r = s.post(f"{BASE}/api/v1/security/login",
               json={"username": username, "password": password, "provider": "db", "refresh": False})
    r.raise_for_status()
    s.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    s.headers["X-CSRFToken"] = s.get(f"{BASE}/api/v1/security/csrf_token/").json()["result"]
    s.headers["Referer"] = BASE
    return s


def dataset_id(admin: requests.Session) -> int:
    q = ("(filters:!((col:table_name,opr:eq,value:{t}),(col:schema,opr:eq,value:{s})))"
         .format(t=TABLE["table"], s=TABLE["schema"]))
    res = admin.get(f"{BASE}/api/v1/dataset/", params={"q": q}).json()["result"]
    return res[0]["id"]


def superset_counts(s: requests.Session, ds_id: int) -> dict[tuple, int]:
    body = {
        "datasource": {"id": ds_id, "type": "table"},
        "force": True,  # bypass cache so we test the query, not a cached result
        "queries": [{"columns": GROUPBY, "metrics": ["count"], "row_limit": 10000,
                     "orderby": [], "filters": []}],
        "result_format": "json", "result_type": "full",
    }
    r = s.post(f"{BASE}/api/v1/chart/data", json=body)
    if r.status_code == 403:
        return {}
    r.raise_for_status()
    rows = r.json()["result"][0]["data"]
    return {tuple(row[c] for c in GROUPBY): int(row["count"]) for row in rows}


def clickhouse_counts(client, where: str) -> dict[tuple, int]:
    sql = (f"SELECT {', '.join(GROUPBY)}, count() FROM {TABLE['schema']}.{TABLE['table']} "
           f"WHERE {where} GROUP BY ALL")
    return {tuple(r[:-1]): int(r[-1]) for r in client.query(sql).result_rows}


def main() -> int:
    ch = clickhouse_connect.get_client(
        host=os.environ.get("CLICKHOUSE_HOST", "clickhouse"),
        port=int(os.environ.get("CLICKHOUSE_PORT", "8123")),
        username=os.environ["CLICKHOUSE_SUPERSET_USER"],
        password=os.environ["CLICKHOUSE_SUPERSET_PASSWORD"],
    )
    admin = login(os.environ.get("SUPERSET_ADMIN_USER", "admin"), os.environ["SUPERSET_ADMIN_PASSWORD"])
    ds_id = dataset_id(admin)

    failures = 0
    lead_total = None
    print(f"{'user':<22} {'rows':>8} {'expected':>9}  divisions seen")
    for user in CONFIG["demo_users"]:
        got = superset_counts(login(user["username"], PASSWORD), ds_id)
        want = clickhouse_counts(ch, user["expect_where"])
        ok = got == want
        failures += not ok
        if user["username"] == "security_lead":
            lead_total = sum(got.values())
        divisions = sorted({k[0] for k in got})
        print(f"{user['username']:<22} {sum(got.values()):>8} {sum(want.values()):>9}  "
              f"{','.join(divisions) or '-'}  {'PASS' if ok else 'FAIL'}")
        if not ok:
            extra = set(got) - set(want)
            missing = set(want) - set(got)
            if extra:
                print(f"    LEAK: saw groups it should not: {sorted(extra)}")
            if missing:
                print(f"    MISSING: {sorted(missing)}")

    if lead_total == 0:
        print("\nRLS verification FAILED: dataset is empty (run make sync-full first)")
        return 1

    print("\nRLS verification", "FAILED" if failures else "PASSED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
