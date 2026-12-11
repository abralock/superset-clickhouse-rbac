from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import requests

from ch import ADMIN, SYNC, URL, ch_insert, ch_query
from dd_sync.clickhouse import ClickHouseClient, ClickHouseError, FindingStore
from dd_sync.sync import load_division_map
from dd_sync.transform import tombstone_row

TABLE = "security.defectdojo_findings"
VIEW = "security.repo_scan_results"
BASE = 9_100_000
T = datetime(2026, 1, 1, tzinfo=timezone.utc)


def fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S") + ".%03d" % (dt.microsecond // 1000)


def row(fid, synced_at=T, **kw):
    base = dict(
        finding_id=fid, division="payments", product_suite="gateway", product_id=9_100_001,
        product="p", repo="r", defect_type="Trivy Scan", title="t", severity="high",
        status="open", active=1, verified=0, false_p=0, is_mitigated=0,
        risk_accepted=0, out_of_scope=0, cwe=0, vulnerability_ids=[],
        component_name="", component_version="", file_path="", line=0,
        found_at="2026-01-01 00:00:00", created_at="2026-01-01 00:00:00",
        last_status_update=None, mitigated_at=None, finding_url="",
        synced_at=fmt(synced_at), is_deleted=0,
    )
    base.update(kw)
    return base


@pytest.fixture
def store():
    ch = ClickHouseClient(URL, SYNC[0], SYNC[1], requests.Session())
    return FindingStore(ch)


@pytest.fixture(autouse=True)
def cleanup():
    yield
    ch_query("ALTER TABLE %s DELETE WHERE finding_id >= 9100000 AND finding_id < 9200000 "
             "SETTINGS mutations_sync=2" % TABLE)


def test_insert_roundtrip_hostile_text(store):
    title = 'a"b\\c\n<script>alert(1)</script> 😀'
    store.write([row(BASE + 1, title=title, file_path="x'y")])
    got = ch_query("SELECT title, file_path FROM %s WHERE finding_id=%d" % (VIEW, BASE + 1))
    assert got == [{"title": title, "file_path": "x'y"}]


def test_write_empty_is_noop():
    class Boom:
        def post(self, *a, **k):
            raise AssertionError("request made for empty insert")

    FindingStore(ClickHouseClient(URL, "u", "p", Boom())).write([])


def test_max_last_status_update(store):
    store.write([row(BASE + 2, last_status_update="2099-01-01 00:00:00")])
    assert store.max_last_status_update() == datetime(2099, 1, 1, tzinfo=timezone.utc)


def test_live_product_state_ignores_tombstoned(store):
    store.write([
        row(BASE + 3, product_id=9_100_101, product_suite="gateway", division="payments"),
        row(BASE + 4, product_id=9_100_102, product_suite="loyalty", division="retail"),
        row(BASE + 5, product_id=9_100_102, product_suite="loyalty", division="retail"),
    ])
    store.write([tombstone_row(BASE + 4, T + timedelta(seconds=1)),
                 tombstone_row(BASE + 5, T + timedelta(seconds=1))])
    state = store.live_product_state()
    assert state[9_100_101] == {("gateway", "payments")}
    assert 9_100_102 not in state


def test_live_count(store):
    before = store.live_count()
    store.write([row(BASE + 6), row(BASE + 7)])
    store.write([tombstone_row(BASE + 7, T + timedelta(seconds=1))])
    assert store.live_count() == before + 1


def test_live_ids_synced_before(store):
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    store.write([row(BASE + 8, synced_at=t0 - timedelta(seconds=1)),
                 row(BASE + 9, synced_at=t0 + timedelta(seconds=1)),
                 row(BASE + 10, synced_at=t0)])
    ids = store.live_ids_synced_before(t0)
    assert BASE + 8 in ids
    assert BASE + 9 not in ids
    assert BASE + 10 not in ids  # strict <
    assert all(isinstance(i, int) for i in ids)


def test_division_map_reads_seed(store):
    assert store.suite_divisions()["gateway"] == ["payments"]
    m = load_division_map(store)
    assert m["gateway"] == "payments"
    assert "legacy-tools" not in m


def test_query_error_carries_clickhouse_text(store):
    with pytest.raises(ClickHouseError, match="HTTP 4|HTTP 5|UNKNOWN_TABLE|Unknown table"):
        store._ch.query("SELECT * FROM security.no_such_table")


@pytest.mark.parametrize("result", [[], [{"m": None}], [{"m": "1970-01-01 00:00:00"}]])
def test_max_last_status_update_none_when_no_value(store, monkeypatch, result):
    monkeypatch.setattr(store._ch, "query", lambda sql, params=None: result)
    assert store.max_last_status_update() is None


def test_naive_t0_rejected(store):
    with pytest.raises(ValueError):
        store.live_ids_synced_before(datetime(2026, 1, 1))


def test_live_product_state_uses_latest_version_only(store):
    store.write([row(BASE + 30, T, product_id=9_100_201, product_suite="gateway", division="payments")])
    store.write([row(BASE + 30, T + timedelta(seconds=5), product_id=9_100_202,
                     product_suite="loyalty", division="retail")])
    state = store.live_product_state()
    assert state[9_100_202] == {("loyalty", "retail")}
    assert 9_100_201 not in state


def test_live_count_counts_finding_once(store):
    before = store.live_count()
    store.write([row(BASE + 31, T)])
    store.write([row(BASE + 31, T + timedelta(seconds=1))])
    store.write([row(BASE + 31, T + timedelta(seconds=2))])
    assert store.live_count() == before + 1


def test_live_ids_synced_before_uses_latest_version(store):
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    store.write([row(BASE + 32, synced_at=t0 - timedelta(seconds=5))])
    store.write([row(BASE + 32, synced_at=t0 + timedelta(seconds=5))])
    assert BASE + 32 not in store.live_ids_synced_before(t0)


def test_resurrection_live_tombstone_live(store):
    before = store.live_count()
    store.write([row(BASE + 33, T, product_id=9_100_203)])
    store.write([tombstone_row(BASE + 33, T + timedelta(seconds=1))])
    assert 9_100_203 not in store.live_product_state()
    store.write([row(BASE + 33, T + timedelta(seconds=2), product_id=9_100_203)])
    assert store.live_product_state()[9_100_203] == {("gateway", "payments")}
    assert BASE + 33 in store.live_ids_synced_before(T + timedelta(seconds=10))
    assert store.live_count() == before + 1


def test_product_ids_of_latest_version(store):
    store.write([row(BASE + 40, T, product_id=9_100_301),
                 row(BASE + 41, T, product_id=9_100_302)])
    store.write([row(BASE + 40, T + timedelta(seconds=5), product_id=9_100_303)])  # moved
    got = store.product_ids_of({BASE + 40, BASE + 41, BASE + 49})  # 49: never stored
    assert got == {BASE + 40: 9_100_303, BASE + 41: 9_100_302}
    assert store.product_ids_of(set()) == {}


def test_product_ids_of_large_set(store):
    """Ids travel as one typed Array(UInt64) parameter, not a string-built IN list."""
    store.write([row(BASE + 42, T, product_id=9_100_304)])
    ids = set(range(BASE + 50_000, BASE + 70_000)) | {BASE + 42}
    assert store.product_ids_of(ids) == {BASE + 42: 9_100_304}


def test_ambiguous_suite_maps_to_empty_division(store, caplog):
    """Two product_suites rows for one suite with different divisions: fail closed."""
    suite = "zz-test-ambiguous-" + uuid.uuid4().hex[:8]  # private: never a real suite
    try:
        ch_insert("security.product_suites",
                  [{"division": d, "product_suite": suite}
                   for d in ("payments", "retail", "retail")], user=ADMIN)
        assert store.suite_divisions()[suite] == ["payments", "retail"]
        with caplog.at_level(logging.ERROR, logger="dd_sync"):
            mapping = load_division_map(store)
        assert mapping[suite] == ""
        assert mapping["gateway"] == "payments"  # normal suites unaffected
        errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert len(errors) == 1
        assert repr(suite) in errors[0] and "['payments', 'retail']" in errors[0]
    finally:
        ch_query("ALTER TABLE security.product_suites DELETE WHERE product_suite = '%s' "
                 "SETTINGS mutations_sync=2" % suite)
    assert suite not in store.suite_divisions()
