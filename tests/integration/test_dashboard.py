"""Superset dashboard checks against the running stack (needs rbac + sync-full)."""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "superset"))
os.environ.setdefault("SUPERSET_URL", "http://superset:8088")
import verify_rls  # noqa: E402

BASE = verify_rls.BASE
PASSWORD = verify_rls.PASSWORD
SLUG = yaml.safe_load((Path(verify_rls.__file__).with_name("rbac.yaml")).read_text())["dashboard"]["slug"]
PUBLIC = os.environ["DD_PUBLIC_URL"].rstrip("/")
LINK_RE = re.compile(r'^<a href="%s/finding/\d+" target="_blank">#\d+</a>$' % re.escape(PUBLIC))


@pytest.fixture(scope="module")
def admin():
    return verify_rls.login(os.environ.get("SUPERSET_ADMIN_USER", "admin"),
                            os.environ["SUPERSET_ADMIN_PASSWORD"])


@pytest.fixture(scope="module")
def ds_id(admin):
    return verify_rls.dataset_id(admin)


def raw_rows(session, ds_id, columns):
    body = {
        "datasource": {"id": ds_id, "type": "table"}, "force": True,
        "queries": [{"columns": columns, "metrics": [], "row_limit": 1000, "orderby": [],
                     "filters": [], "is_timeseries": False}],
        "result_format": "json", "result_type": "full",
    }
    r = session.post(f"{BASE}/api/v1/chart/data", json=body)
    r.raise_for_status()
    return r.json()["result"][0]["data"]


def test_findings_table_links_scoped(ds_id):
    s = verify_rls.login("payments_manager", PASSWORD)
    rows = raw_rows(s, ds_id, ["finding_link", "product_suite"])
    assert rows, "payments_manager sees no rows (run make sync-full)"
    assert {r["product_suite"] for r in rows} <= {"gateway", "billing", "fraud"}
    for r in rows:
        assert LINK_RE.match(r["finding_link"]), r["finding_link"]


def test_unassigned_sees_no_links(ds_id):
    s = verify_rls.login("unassigned_user", PASSWORD)
    assert raw_rows(s, ds_id, ["finding_link", "product_suite"]) == []


def test_charts_exist(admin):
    r = admin.get(f"{BASE}/api/v1/dashboard/{SLUG}/charts")
    r.raise_for_status()
    names = [c["slice_name"] for c in r.json()["result"]]
    assert len(names) == 8, names
    assert "Findings to review" in names
    assert "Marked false positive (last 30 days)" in names
    assert "Findings by scanner" not in names
