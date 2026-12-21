"""Superset dashboard checks against the running stack (needs rbac + sync-full)."""
from __future__ import annotations

import json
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


SUITES = {"payments": {"gateway", "billing", "fraud"}, "retail": {"storefront", "loyalty"}}


def manager_rows(ds_id, division):
    s = verify_rls.login("%s_manager" % division, PASSWORD)
    rows = raw_rows(s, ds_id, ["finding_id", "division", "product_suite", "finding_link"])
    assert rows, "%s_manager sees no rows (run make sync-full)" % division
    assert len(rows) < 1000, "row_limit reached: the scoping checks would be partial"
    return rows


@pytest.mark.parametrize("division", sorted(SUITES))
def test_findings_table_links_scoped(ds_id, division):
    for r in manager_rows(ds_id, division):
        assert r["division"] == division, r
        assert r["product_suite"] in SUITES[division], r
        assert LINK_RE.match(r["finding_link"]), r["finding_link"]
        # the link points at this row's own finding
        assert r["finding_link"].endswith(">#%d</a>" % r["finding_id"]), r


def test_managers_see_disjoint_findings(ds_id):
    payments = {r["finding_id"] for r in manager_rows(ds_id, "payments")}
    retail = {r["finding_id"] for r in manager_rows(ds_id, "retail")}
    assert payments.isdisjoint(retail), sorted(payments & retail)[:10]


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


TREND_CHART = "Findings over time by severity"


def test_chart_time_ranges(admin):
    """Status charts have no time range, so open findings of any age show; the trend chart's
    window ends at now, so it includes today (Superset's "Last quarter" ends at today 00:00)."""
    r = admin.get(f"{BASE}/api/v1/dashboard/{SLUG}/charts")
    r.raise_for_status()
    for c in r.json()["result"]:
        fd = c["form_data"]
        want = "90 days ago : now" if c["slice_name"] == TREND_CHART else "No filter"
        assert fd["time_range"] == want, (c["slice_name"], fd["time_range"])
        temporal = [f["comparator"] for f in fd.get("adhoc_filters", [])
                    if f.get("operator") == "TEMPORAL_RANGE"]
        assert temporal == [want], (c["slice_name"], temporal)


def test_open_findings_kpi_counts_every_open_finding(admin, ds_id):
    """The "Open findings" number, run as the dashboard runs it, equals the open findings the
    user may see with no time filter at all."""
    r = admin.get(f"{BASE}/api/v1/dashboard/{SLUG}/charts")
    r.raise_for_status()
    fd = next(c for c in r.json()["result"] if c["slice_name"] == "Open findings")["form_data"]
    s = verify_rls.login("payments_manager", PASSWORD)

    def count(form_data):
        filters = [{"col": "status", "op": "==", "val": "open"}]
        q = {"columns": [], "metrics": ["count"], "row_limit": 10, "extras": {"where": ""}}
        if form_data is not None:  # as the dashboard sends it: time_range + the TEMPORAL_RANGE filter
            filters += [{"col": f["subject"], "op": f["operator"], "val": f["comparator"]}
                        for f in form_data["adhoc_filters"] if f.get("operator") == "TEMPORAL_RANGE"]
            q["time_range"] = form_data["time_range"]
        q["filters"] = filters
        body = {"datasource": {"id": ds_id, "type": "table"}, "force": True, "queries": [q],
                "result_format": "json", "result_type": "full"}
        resp = s.post(f"{BASE}/api/v1/chart/data", json=body)
        resp.raise_for_status()
        return resp.json()["result"][0]["data"][0]["count"]

    assert count(fd) == count(None) > 0


# --- the dashboard's own query for "Findings to review" ---------------------------------
# Derives the request from the chart's SAVED params, the way the table plugin does, so it
# fails if the chart is switched to another query mode without the params staying valid
# (a raw-mode table on ClickHouse does not expand calculated columns in Superset 6.1).
RANK = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}


def frontend_query(params):
    mode = params.get("query_mode", "aggregate")
    if mode == "raw":
        columns, metrics = list(params["all_columns"]), None  # raw mode sends no "metrics"
    else:
        columns, metrics = list(params["groupby"]), list(params.get("metrics") or [])
    filters = [{"col": f["subject"], "op": f["operator"], "val": f["comparator"]}
               for f in params.get("adhoc_filters", [])
               if f.get("expressionType") == "SIMPLE" and f["operator"] in ("==", "TEMPORAL_RANGE")]
    orderby = [json.loads(o) for o in params.get("order_by_cols", [])]
    q = {"columns": columns, "filters": filters, "orderby": orderby,
         "row_limit": params["row_limit"], "extras": {"having": "", "where": ""},
         "time_range": params["time_range"]}  # the dashboard sends it with every query
    if metrics is not None:
        q["metrics"] = metrics
    return mode, q


def test_findings_to_review_as_the_dashboard_runs_it(admin, ds_id):
    r = admin.get(f"{BASE}/api/v1/chart/", params={"q": json.dumps(
        {"filters": [{"col": "slice_name", "opr": "eq", "value": "Findings to review"}]})})
    r.raise_for_status()
    (chart,) = r.json()["result"]
    full = admin.get(f"{BASE}/api/v1/chart/{chart['id']}")
    full.raise_for_status()
    params = json.loads(full.json()["result"]["params"])
    assert params.get("allow_render_html") is True
    mode, q = frontend_query(params)
    expected = ["finding_link", "severity", "title", "product_suite", "product",
                "repo", "source", "defect_type", "found_at"]
    assert q["columns"] == expected, (mode, q["columns"])
    assert q["orderby"], "chart saves no ordering"

    s = verify_rls.login("payments_manager", PASSWORD)
    body = {"datasource": {"id": ds_id, "type": "table"}, "force": True,
            "queries": [q], "result_format": "json", "result_type": "full"}
    resp = s.post(f"{BASE}/api/v1/chart/data", json=body)
    assert resp.status_code == 200, (mode, resp.text[:300])
    rows = resp.json()["result"][0]["data"]
    assert rows and len(rows) <= params["row_limit"]
    for r_ in rows:
        assert set(expected) <= set(r_), r_
        assert LINK_RE.match(r_["finding_link"]), r_["finding_link"]
        assert r_["product_suite"] in SUITES["payments"], r_
    ids = [r_["finding_link"] for r_ in rows]
    assert len(ids) == len(set(ids)), "a finding appears twice"
    keys = [(RANK[r_["severity"]], r_["found_at"]) for r_ in rows]
    assert keys == sorted(keys), "rows are not ordered by severity rank, then found_at"
