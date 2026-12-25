"""End-to-end: real DefectDojo (3.6, or 2.40 in CI's sync-defectdojo-2-40) -> dd_sync -> ClickHouse view -> Superset RLS.

Needs the stack + DefectDojo up, seeded and fully synced (make defectdojo-up
defectdojo-seed sync-full rbac). Every test restores what it changed in `finally` and
re-syncs, so the file can run repeatedly, in any order, on the same stack. Targets are
picked from the view at run time, never by hard-coded id.

Tests 1-4 follow the plan's order; the last three pin DefectDojo behaviour the sync
relies on (ordering, duplicate -> last_status_update, 404 for invisible findings).
"""
from __future__ import annotations

import logging
import os
import re
import sys
import time
import uuid
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest

from ch import ADMIN, ch_insert, ch_query
from dd import (dd_admin, dd_login, grant_everything, grant_product_type, has_everything,
                revoke_everything, revoke_product_type, run_sync, store)
from dd_sync.sync import GuardError

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "superset"))
os.environ.setdefault("SUPERSET_URL", "http://superset:8088")
import verify_rls  # noqa: E402

MUTATES_DEFECTDOJO = True  # see conftest.py: dev/CI DefectDojo only
VIEW = "security.repo_scan_results"
TABLE = "security.defectdojo_findings"
SS_PASSWORD = verify_rls.PASSWORD
FP_CHART = "Marked false positive (last 30 days)"
# The anti-goal check from spec section 7: these settings must not let a stale row through.
FINAL_SETTINGS = "SETTINGS optimize_move_to_prewhere_if_final=1, use_skip_indexes_if_final=1"


# ---------------------------------------------------------------- helpers

@pytest.fixture(scope="module")
def dd():
    return dd_admin()


@pytest.fixture(scope="module")
def ss_admin():
    return verify_rls.login(os.environ.get("SUPERSET_ADMIN_USER", "admin"),
                            os.environ["SUPERSET_ADMIN_PASSWORD"])


@pytest.fixture(scope="module")
def ds_id(ss_admin):
    return verify_rls.dataset_id(ss_admin)


@pytest.fixture(scope="module")
def ptypes(dd):
    return {t["name"]: t["id"] for t in dd.list("product_types/")}


def one(sql: str):
    rows = ch_query(sql)
    assert rows, sql
    return rows[0]


def superset_query(username, ds_id, columns, metrics=("count",), filters=(), where="",
                   time_range=None):
    """time_range: a chart's saved time_range, sent as the dashboard sends it (on found_at)."""
    s = verify_rls.login(username, SS_PASSWORD)
    query = {"columns": list(columns), "metrics": list(metrics), "row_limit": 10000,
             "orderby": [], "filters": list(filters), "extras": {"where": where},
             "is_timeseries": False}
    if time_range is not None:
        query["time_range"] = time_range
    body = {
        "datasource": {"id": ds_id, "type": "table"}, "force": True,
        "queries": [query], "result_format": "json", "result_type": "full",
    }
    r = s.post(f"{verify_rls.BASE}/api/v1/chart/data", json=body)
    r.raise_for_status()
    return r.json()["result"][0]["data"]


def chart_form_data(ss_admin, name):
    slug = verify_rls.CONFIG["dashboard"]["slug"]
    r = ss_admin.get(f"{verify_rls.BASE}/api/v1/dashboard/{slug}/charts")
    r.raise_for_status()
    return next(c for c in r.json()["result"] if c["slice_name"] == name)["form_data"]


def chart_filters(ss_admin, name):
    """The saved chart's adhoc filters as chart-data (filters, extra WHERE)."""
    chart = {"form_data": chart_form_data(ss_admin, name)}
    filters, where = [], []
    for f in chart["form_data"].get("adhoc_filters", []):
        if f["expressionType"] == "SQL":
            where.append("(%s)" % f["sqlExpression"])
        else:  # including the TEMPORAL_RANGE filter: Superset applies time_range through it
            filters.append({"col": f["subject"], "op": f["operator"], "val": f["comparator"]})
    return filters, " AND ".join(where)


def fp_kpi(ss_admin, ds_id, username):
    filters, where = chart_filters(ss_admin, FP_CHART)
    assert {"col": "status", "op": "==", "val": "false_positive"} in filters
    time_range = chart_form_data(ss_admin, FP_CHART)["time_range"]
    rows = superset_query(username, ds_id, [], ["count"], filters, where, time_range)
    return int(rows[0]["count"]) if rows else 0


def view_row(fid):
    return ch_query("SELECT status, division, count() OVER () AS n FROM %s WHERE finding_id=%d"
                    % (VIEW, fid))


def throwaway_finding(dd, ptypes, suite="gateway", test=None, found=None):
    """A fresh finding on an existing payments Test, so destructive tests never touch seed data.

    found: the finding's date (DefectDojo `date`, the dashboard's found_at); default today."""
    if test is None:
        # Through a finding: 3.x has no Product Type filter on tests/ and answers 400 to unknown ones.
        seeded = dd.get_json("findings/", test__engagement__product__prod_type=ptypes[suite],
                             o="id", limit=1)["results"][0]
        test = dd.get_json("tests/%d/" % seeded["test"])
    f = dd.post_json("findings/", {
        "test": test["id"], "found_by": [test["test_type"]],
        "title": "e2e throwaway %s" % uuid.uuid4().hex[:8], "severity": "Low",
        "numerical_severity": "S3", "date": (found or date.today()).isoformat(),
        "description": "Created and deleted by tests/integration/test_e2e_sync.py",
        "active": True, "verified": True})
    return f["id"]


def throwaway_engagement(dd, product, name):
    """An Engagement called `name` in `product`, with one Trivy Test."""
    today = date.today().isoformat()
    eng = dd.post_json("engagements/", {
        "name": name, "product": product["id"], "engagement_type": "CI/CD",
        "status": "In Progress", "target_start": today, "target_end": today,
        "deduplication_on_engagement": True})
    test_type = next(t for t in dd.list("test_types/", name="Trivy Scan")
                     if t["name"] == "Trivy Scan")
    test = dd.post_json("tests/", {
        "engagement": eng["id"], "test_type": test_type["id"], "title": "Trivy Scan",
        "target_start": today + "T00:00:00Z", "target_end": today + "T00:00:00Z"})
    return eng, test


def throwaway_repo(dd, ptypes, tag, repo, product_name=None):
    """A new Product (in gateway) with one Engagement named `repo` and one Trivy Test.
    The caller deletes the Product (`delete_product`)."""
    product = dd.post_json("products/", {
        "name": product_name or "e2e-throwaway-%s" % tag, "prod_type": ptypes["gateway"],
        "description": "Created and deleted by tests/integration/test_e2e_sync.py"})
    eng, test = throwaway_engagement(dd, product, repo)
    return product, eng, test


def delete_finding(dd, fid):
    dd.call("DELETE", "findings/%d/" % fid, ok=(404,))
    assert dd.call("GET", "findings/%d/" % fid, ok=(404,)).status_code == 404


def dead_count():
    """Findings whose latest version is a tombstone (deleted or duplicate)."""
    return one("SELECT countIf(d = 1) AS c FROM (SELECT argMax(is_deleted, synced_at) AS d "
               "FROM %s GROUP BY finding_id)" % TABLE)["c"]


def lsu(dd, fid):
    return datetime.fromisoformat(
        dd.get_json("findings/%d/" % fid)["last_status_update"].replace("Z", "+00:00"))


# ---------------------------------------------------------------- 1-5 (plan order)

def test_false_positive_flow(dd, ss_admin, ds_id):
    fid = one("SELECT finding_id FROM %s WHERE division='payments' AND status='open' "
              "ORDER BY finding_id LIMIT 1" % VIEW)["finding_id"]
    orig = dd.get_json("findings/%d/" % fid)
    before = fp_kpi(ss_admin, ds_id, "payments_manager")
    try:
        dd.patch("findings/%d/" % fid, {"false_p": True, "active": False, "verified": False})
        run_sync("incremental")

        rows = view_row(fid)
        assert len(rows) == 1 and rows[0]["n"] == 1, rows
        assert rows[0]["status"] == "false_positive"
        after = fp_kpi(ss_admin, ds_id, "payments_manager")
        assert after >= 1
        assert after == before + 1, (before, after)
    finally:
        dd.patch("findings/%d/" % fid, {k: orig[k] for k in ("active", "verified", "false_p")})
        run_sync("incremental")
        assert [r["status"] for r in view_row(fid)] == ["open"]


def test_moved_product_leaves_old_division(dd, ptypes, ds_id):
    pid = one("SELECT product_id, count() AS c FROM %s WHERE product_suite='gateway' "
              "GROUP BY product_id ORDER BY c DESC, product_id LIMIT 1" % VIEW)["product_id"]
    product = dd.get_json("products/%d/" % pid)
    assert product["prod_type"] == ptypes["gateway"]
    by_product = [{"col": "product", "op": "==", "val": product["name"]}]
    try:
        dd.patch("products/%d/" % pid, {"prod_type": ptypes["storefront"]})
        result = run_sync("incremental", overlap_minutes=0)
        assert pid in result.resynced_products

        stale = one("SELECT count() AS c FROM %s WHERE product_id=%d AND division='payments' %s"
                    % (VIEW, pid, FINAL_SETTINGS))["c"]
        moved = one("SELECT count() AS c FROM %s WHERE product_id=%d AND division='retail' %s"
                    % (VIEW, pid, FINAL_SETTINGS))["c"]
        assert stale == 0
        assert moved > 0

        assert superset_query("payments_manager", ds_id, ["division"], filters=by_product) == []
        retail = superset_query("retail_manager", ds_id, ["division"], filters=by_product)
        assert [r["division"] for r in retail] == ["retail"]
        assert int(retail[0]["count"]) == moved
    finally:
        dd.patch("products/%d/" % pid, {"prod_type": ptypes["gateway"]})
        run_sync("incremental", overlap_minutes=0)
        back = ch_query("SELECT DISTINCT division, product_suite FROM %s WHERE product_id=%d"
                        % (VIEW, pid))
        assert back == [{"division": "payments", "product_suite": "gateway"}]


def _set_suite_division(suite, division):
    ch_query("ALTER TABLE security.product_suites DELETE WHERE product_suite='%s' "
             "SETTINGS mutations_sync=2" % suite)
    ch_insert("security.product_suites", [{"division": division, "product_suite": suite}],
              user=ADMIN)


def test_mapping_change():
    assert ch_query("SELECT division FROM security.product_suites "
                    "WHERE product_suite='loyalty'") == [{"division": "retail"}]
    try:
        _set_suite_division("loyalty", "data")
        result = run_sync("incremental", overlap_minutes=0)
        assert result.resynced_products  # the mapping change, not the overlap, moved them
        rows = ch_query("SELECT division, count() AS c FROM %s WHERE product_suite='loyalty' "
                        "GROUP BY division" % VIEW)
        assert [r["division"] for r in rows] == ["data"] and rows[0]["c"] > 0, rows
    finally:
        _set_suite_division("loyalty", "retail")
        run_sync("incremental", overlap_minutes=0)
        assert [r["division"] for r in ch_query(
            "SELECT DISTINCT division FROM %s WHERE product_suite='loyalty'" % VIEW)] == ["retail"]


def test_deleted_finding_tombstoned(dd, ptypes):
    fid = throwaway_finding(dd, ptypes)
    deleted = False
    try:
        run_sync("incremental")
        assert len(view_row(fid)) == 1

        delete_finding(dd, fid)
        deleted = True
        result = run_sync("full")
        assert result.tombstoned >= 1
        assert view_row(fid) == []
    finally:
        if not deleted:
            delete_finding(dd, fid)
            run_sync("full")


STATUS_CHARTS = ("Open findings", "Critical + high open", "Top repositories (open)",
                 "Findings to review", "Findings by product suite and severity",
                 "Findings by defect type")


def test_dashboard_time_range_keeps_today_and_old_findings(dd, ptypes, ss_admin, ds_id):
    """The charts run with their saved time_range on found_at. An open finding found today and
    one found 400 days ago must both be on every status chart; the trend chart covers the last
    90 days up to now, so it has today's finding but not the old one."""
    today = throwaway_finding(dd, ptypes)
    old = throwaway_finding(dd, ptypes, found=date.today() - timedelta(days=400))
    try:
        run_sync("incremental")
        assert len(view_row(today)) == 1 and len(view_row(old)) == 1
        ids = {"col": "finding_id", "op": "IN", "val": [today, old]}
        for name in STATUS_CHARTS + ("Findings over time by severity",):
            form = chart_form_data(ss_admin, name)
            filters, where = chart_filters(ss_admin, name)
            rows = superset_query("payments_manager", ds_id, ["finding_id"], [], filters + [ids],
                                  where, form["time_range"])
            seen = {r["finding_id"] for r in rows}
            expected = {today} if name == "Findings over time by severity" else {today, old}
            if name == "Critical + high open":
                expected = set()  # the throwaway findings are Low
            assert seen == expected, (name, form["time_range"], seen)
    finally:
        delete_finding(dd, today)
        delete_finding(dd, old)
        run_sync("full")


def test_seeded_repos_have_one_source():
    """The seed names every Product <suite>:<repo> and its one Engagement gitlab or azure:
    repo is the Product name without the suite, source the Engagement."""
    rows = ch_query("SELECT product_suite, product, repo, groupUniqArray(source) AS s FROM %s "
                    "GROUP BY product_suite, product, repo" % VIEW)
    assert rows
    bad = [r for r in rows if r["product"] != "%s:%s" % (r["product_suite"], r["repo"])
           or r["s"] not in (["gitlab"], ["azure-devops"])]
    assert not bad, bad[:5]
    assert {r["s"][0] for r in rows} == {"gitlab", "azure-devops"}


def test_one_repo_in_two_source_systems(dd, ptypes, ds_id):
    """Product = <suite>:<repo> with the Engagements gitlab and azure: both findings carry the
    same repo, taken from the Product name, and each its own source."""
    tag = uuid.uuid4().hex[:8]
    repo = "e2e-throwaway-%s" % tag
    product, _, test = throwaway_repo(dd, ptypes, tag, "gitlab", product_name="gateway:" + repo)
    deleted = False
    try:
        in_gitlab = throwaway_finding(dd, ptypes, test=test)
        _, azure_test = throwaway_engagement(dd, product, "Azure")  # the case does not matter
        in_azure = throwaway_finding(dd, ptypes, test=azure_test)
        run_sync("incremental")
        rows = ch_query("SELECT finding_id, product, repo, source, division FROM %s "
                        "WHERE finding_id IN (%d, %d)" % (VIEW, in_gitlab, in_azure))
        assert {r["finding_id"]: (r["product"], r["repo"], r["source"], r["division"])
                for r in rows} == {
            in_gitlab: ("gateway:" + repo, repo, "gitlab", "payments"),
            in_azure: ("gateway:" + repo, repo, "azure-devops", "payments")}

        # The dashboard's Source filter tells the two apart, under RLS.
        by_repo = [{"col": "repo", "op": "==", "val": repo},
                   {"col": "source", "op": "==", "val": "azure-devops"}]
        rows = superset_query("payments_manager", ds_id, ["finding_id"], filters=by_repo)
        assert [r["finding_id"] for r in rows] == [in_azure], rows

        delete_product(dd, product)
        deleted = True
        run_sync("full")
        assert view_row(in_gitlab) == [] and view_row(in_azure) == []
    finally:
        if not deleted:
            delete_product(dd, product)
            run_sync("full")


def test_source_from_name_prefix_then_tag(dd, ptypes, ds_id):
    """The earlier layout, Engagement = repo. No prefix: the scm tag is used. Prefix added
    (a rename): the prefix wins over the tag."""
    tag = uuid.uuid4().hex[:8]
    repo = "e2e-throwaway-%s-repo" % tag
    product, eng, test = throwaway_repo(dd, ptypes, tag, repo)
    deleted = False
    try:
        fid = throwaway_finding(dd, ptypes, test=test)
        dd.patch("findings/%d/" % fid, {"tags": ["scm:gitlab", "e2e"]})
        run_sync("incremental")
        assert ch_query("SELECT repo, source FROM %s WHERE finding_id=%d" % (VIEW, fid)) == \
            [{"repo": repo, "source": "gitlab"}]

        # A rename does not move last_status_update: the full sync rewrites every row.
        dd.patch("engagements/%d/" % eng["id"], {"name": "azure:" + repo})
        run_sync("full")
        assert ch_query("SELECT repo, source FROM %s WHERE finding_id=%d" % (VIEW, fid)) == \
            [{"repo": "azure:" + repo, "source": "azure-devops"}]

        # Superset exposes the column, under RLS, to a division user.
        by_id = [{"col": "finding_id", "op": "==", "val": fid}]
        rows = superset_query("payments_manager", ds_id, ["source"], filters=by_id)
        assert [r["source"] for r in rows] == ["azure-devops"], rows

        delete_product(dd, product)
        deleted = True
        run_sync("full")
        assert view_row(fid) == []
    finally:
        if not deleted:
            delete_product(dd, product)
            run_sync("full")


def test_guard_on_reduced_permissions(dd, ptypes):
    name = os.environ["DD_SYNC_USER"]
    user = next(u for u in dd.list("users/", username=name) if u["username"] == name)
    st = store()
    live = st.live_count()
    tombs = dead_count()
    try:
        revoke_everything(dd, user["id"])
        grant_product_type(dd, user["id"], ptypes["gateway"])

        with pytest.raises(GuardError):
            run_sync("full")
        assert st.live_count() == live
        assert dead_count() == tombs  # no new tombstones
    finally:
        grant_everything(dd, user["id"])
        revoke_product_type(dd, user["id"], ptypes["gateway"])
        run_sync("full")
        assert st.live_count() == live


def test_partial_permission_loss_not_tombstoned(dd, ptypes, caplog):
    """R13: dd_sync loses one small product type (too little for the 80% guard). Its
    findings 404 for dd_sync, but they must not be tombstoned; one warning counts them."""
    name = os.environ["DD_SYNC_USER"]
    user = next(u for u in dd.list("users/", username=name) if u["username"] == name)
    st = store()
    live = st.live_count()
    tombs = dead_count()
    sizes = {r["product_suite"]: int(r["c"]) for r in ch_query(
        "SELECT product_suite, count() AS c FROM %s GROUP BY product_suite" % VIEW)}
    hidden_suite = min((c, n) for n, c in sizes.items() if n in ptypes)[1]
    assert sizes[hidden_suite] > 0
    assert live - sizes[hidden_suite] >= 0.8 * live, "pick a smaller product type"
    granted = []
    try:
        revoke_everything(dd, user["id"])
        for suite, pt in sorted(ptypes.items()):
            if suite != hidden_suite:
                grant_product_type(dd, user["id"], pt)
                granted.append(pt)

        with caplog.at_level(logging.WARNING, logger="dd_sync"):
            result = run_sync("full")

        assert result.tombstoned == 0
        assert dead_count() == tombs
        assert st.live_count() == live
        counts = [int(m.group(1)) for m in (
            re.match(r"^(\d+) findings in products not visible to the sync user were not "
                     r"tombstoned", r.getMessage()) for r in caplog.records) if m]
        assert counts == [sizes[hidden_suite]], (hidden_suite, counts)
        assert len([r for r in caplog.records
                    if "does not see every product" in r.getMessage()]) == 1
    finally:
        grant_everything(dd, user["id"])
        for pt in granted:
            revoke_product_type(dd, user["id"], pt)
        run_sync("full")
        assert st.live_count() == live


def delete_product(dd, product, timeout=60):
    dd.call("DELETE", "products/%d/" % product["id"], ok=(404,))
    deadline = time.time() + timeout
    while dd.call("GET", "products/%d/" % product["id"], ok=(404,)).status_code != 404:
        assert time.time() < deadline, "product %d still exists after DELETE" % product["id"]
        time.sleep(1)


def test_deleted_product_findings_tombstoned(dd, ptypes):
    """R15: with dd_sync's global Reader, a deleted Product's findings (now 404 and in a
    product nobody sees) are tombstoned by the full sync."""
    name = os.environ["DD_SYNC_USER"]
    uid = next(u for u in dd.list("users/", username=name) if u["username"] == name)["id"]
    assert has_everything(dd, uid), "dd_sync must see everything (global Reader / staff)"
    tag = uuid.uuid4().hex[:8]
    product, _, test = throwaway_repo(dd, ptypes, tag, "e2e-throwaway-%s-repo" % tag)
    deleted = False
    try:
        fids = [throwaway_finding(dd, ptypes, test=test) for _ in range(2)]
        run_sync("incremental")
        assert all(len(view_row(f)) == 1 for f in fids)

        delete_product(dd, product)
        deleted = True
        assert all(dd.call("GET", "findings/%d/" % f, ok=(404,)).status_code == 404
                   for f in fids)
        result = run_sync("full")
        assert result.tombstoned >= 2
        assert all(view_row(f) == [] for f in fids)
    finally:
        if not deleted:
            delete_product(dd, product)
            run_sync("full")


# ---------------------------------------------------------------- DefectDojo behaviour pins

def test_ordering_last_status_update_desc_then_id():
    """(a) `o=-last_status_update,id` is a valid ordering and DefectDojo applies it."""
    s = dd_login(os.environ["DD_SYNC_USER"], os.environ["DD_SYNC_PASSWORD"])
    bogus = s.call("GET", "findings/", ok=(400,), params={"o": "no_such_field", "limit": 1})
    assert bogus.status_code == 400  # unknown orderings are rejected, not silently ignored
    body = s.get_json("findings/", o="-last_status_update,id", limit=500)
    keys = [(datetime.fromisoformat(f["last_status_update"].replace("Z", "+00:00")), f["id"])
            for f in body["results"]]
    assert len(keys) == min(500, body["count"])
    assert keys == sorted(keys, key=lambda k: (-k[0].timestamp(), k[1]))


def test_duplicate_updates_last_status_update(dd, ptypes):
    """(b) Marking a finding duplicate bumps last_status_update, so incremental sees it."""
    fid = throwaway_finding(dd, ptypes)
    try:
        run_sync("incremental")
        assert len(view_row(fid)) == 1
        t1 = lsu(dd, fid)
        time.sleep(1.1)
        dd.patch("findings/%d/" % fid, {"duplicate": True, "active": False, "verified": False})
        assert dd.get_json("findings/%d/" % fid)["duplicate"] is True
        assert lsu(dd, fid) > t1
        run_sync("incremental")
        assert view_row(fid) == []  # duplicate -> tombstone
    finally:
        delete_finding(dd, fid)
        run_sync("full")


def test_invisible_finding_is_404(dd, ptypes):
    """(c) A finding the caller cannot see is 404 (so finding_exists() must use dd_sync's
    global Reader token, or a permission gap would look like a deletion)."""
    pm = dd_login("payments_manager", os.environ["DD_DEMO_USER_PASSWORD"])
    retail = dd.get_json("findings/", test__engagement__product__prod_type=ptypes["storefront"],
                         limit=1)["results"][0]["id"]
    gateway = dd.get_json("findings/", test__engagement__product__prod_type=ptypes["gateway"],
                          limit=1)["results"][0]["id"]
    assert pm.call("GET", "findings/%d/" % retail, ok=(403, 404)).status_code == 404
    assert pm.call("GET", "findings/%d/" % gateway).status_code == 200
