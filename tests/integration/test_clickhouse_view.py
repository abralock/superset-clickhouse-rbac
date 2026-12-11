from __future__ import annotations

import pytest

from ch import RO, SYNC, ChError, ch_insert, ch_query

T1 = "2026-01-01 00:00:00.000"
T2 = "2026-01-01 00:10:00.000"
TABLE = "security.defectdojo_findings"
VIEW = "security.repo_scan_results"


def row(fid, synced_at, **kw):
    base = dict(
        finding_id=fid, division="payments", product_suite="gateway", product_id=1,
        product="p", repo="r", defect_type="Trivy Scan", title="t", severity="high",
        status="open", active=1, verified=0, false_p=0, is_mitigated=0,
        risk_accepted=0, out_of_scope=0, cwe=0, vulnerability_ids=[],
        component_name="", component_version="", file_path="", line=0,
        found_at="2026-01-01 00:00:00", created_at="2026-01-01 00:00:00",
        last_status_update=None, mitigated_at=None, finding_url="",
        synced_at=synced_at, is_deleted=0,
    )
    base.update(kw)
    return base


@pytest.fixture(autouse=True)
def cleanup():
    yield
    ch_query("ALTER TABLE %s DELETE WHERE finding_id >= 9000000 "
             "SETTINGS mutations_sync=2" % TABLE)


def test_latest_version_wins():
    ch_insert(TABLE, [row(9000001, T1, status="open"),
                      row(9000001, T2, status="false_positive")])
    rows = ch_query("SELECT status FROM %s WHERE finding_id=9000001" % VIEW)
    assert rows == [{"status": "false_positive"}]


def test_tombstone_hides_row():
    ch_insert(TABLE, [row(9000002, T1),
                      {"finding_id": 9000002, "synced_at": T2, "is_deleted": 1}])
    assert ch_query("SELECT count() AS c FROM %s WHERE finding_id=9000002" % VIEW) == [{"c": 0}]


def test_moved_finding_never_visible_to_old_division():
    ch_insert(TABLE, [row(9000003, T1, division="payments", product_suite="gateway"),
                      row(9000003, T2, division="retail", product_suite="storefront")])
    q = ("SELECT count() AS c FROM %s WHERE division='%s' AND finding_id=9000003 "
         "SETTINGS optimize_move_to_prewhere_if_final=1, use_skip_indexes_if_final=1")
    assert ch_query(q % (VIEW, "payments")) == [{"c": 0}]
    assert ch_query(q % (VIEW, "retail")) == [{"c": 1}]


def test_superset_ro_can_read_view_not_write():
    ch_query("SELECT count() FROM %s" % VIEW, user=RO)
    with pytest.raises(ChError, match="READONLY|ACCESS_DENIED"):
        ch_insert(TABLE, [row(9000004, T1)], user=RO)


def test_dd_sync_grants():
    ch_insert(TABLE, [row(9000005, T1)], user=SYNC)
    ch_query("SELECT count() FROM security.product_suites", user=SYNC)
    with pytest.raises(ChError):
        ch_query("SELECT count() FROM system.users", user=SYNC)


def test_schema_layout():
    rows = ch_query("SELECT name, engine FROM system.tables WHERE database='security'")
    got = {r["name"]: r["engine"] for r in rows}
    got.pop("repo_scan_results_legacy", None)
    assert got == {"defectdojo_findings": "ReplacingMergeTree",
                   "repo_scan_results": "View",
                   "product_suites": "MergeTree"}
