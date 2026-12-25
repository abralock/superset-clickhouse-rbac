from __future__ import annotations

import copy
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests

from dd_sync.config import Settings
from dd_sync.defectdojo import DefectDojoClient
from dd_sync.http import make_session
from dd_sync.sync import GuardError, run_full, run_incremental
from dd_sync.transform import to_row
from fake_store import FakeStore

FIXTURE = json.loads((Path(__file__).parent.parent / "fixtures" / "finding_open.json").read_text())
PTYPES = {1: "gateway", 2: "storefront", 3: "billing", 4: "legacy-tools"}
DIVISIONS = {"gateway": "payments", "storefront": "retail", "billing": "enterprise"}
OLD = "2026-12-01T00:00:00Z"
RECENT = "2026-12-10T12:00:00Z"
NOW1 = datetime(2026, 12, 11, 3, 0, 0, 123456, tzinfo=timezone.utc)
NOW2 = NOW1 + timedelta(minutes=15)
NOW3 = NOW2 + timedelta(minutes=15)


def settings(page_size=500):
    return Settings(dd_api_url="http://unused", dd_token="abc", dd_user=None, dd_password=None,
                    dd_public_url="https://dd.example", ch_url="", ch_user="", ch_password="",
                    page_size=page_size)


def client(fake, page_size=500):
    return DefectDojoClient(fake.url, fake.token, make_session(True, backoff_factor=0), page_size)


def set_products(fake, products):
    """products: {product_id: product_type_id}"""
    fake.product_types = [{"id": i, "name": n} for i, n in sorted(PTYPES.items())]
    fake.products = [{"id": pid, "name": "Product %d" % pid, "prod_type": pt}
                     for pid, pt in sorted(products.items())]


def finding(fid, pid, ptype, lsu, **over):
    f = copy.deepcopy(FIXTURE)
    f["id"] = fid
    f["last_status_update"] = lsu
    product = f["related_fields"]["test"]["engagement"]["product"]
    product["id"] = pid
    product["name"] = "Product %d" % pid
    product["prod_type"] = {"id": ptype, "name": PTYPES[ptype]}
    f.update(over)
    return f


def move_product(fake, pid, ptype):
    for p in fake.products:
        if p["id"] == pid:
            p["prod_type"] = ptype
    for f in fake.findings:
        product = f["related_fields"]["test"]["engagement"]["product"]
        if product["id"] == pid:
            product["prod_type"] = {"id": ptype, "name": PTYPES[ptype]}


def finding_requests(fake):
    return [r for r in fake.requests if r["path"] == "/api/v2/findings/"]


def seed_store(store, findings, now):
    store.write([to_row(f, store.division_map(), "https://dd.example", now) for f in findings])


def ts(i):
    return "2026-12-10T%02d:%02d:00Z" % (10 + i // 60, i % 60)


# --- incremental ------------------------------------------------------------------------

def test_incremental_writes_only_changes(fake_dd):
    set_products(fake_dd, {9: 1})
    old = [finding(i, 9, 1, "2026-12-10T10:0%dZ" % i) for i in (1, 2, 3)]
    new = [finding(i, 9, 1, "2026-12-10T12:0%dZ" % i) for i in (4, 5)]
    fake_dd.findings = old + new
    store = FakeStore(DIVISIONS)
    seed_store(store, [finding(99, 9, 1, "2026-12-10T11:00:00Z")], NOW1)  # since = 10:30
    for f in old:
        seed_store(store, [f], NOW1)

    result = run_incremental(settings(page_size=2), client(fake_dd, 2), store, NOW2)

    written = sorted(r["finding_id"] for r in store.rows if r["synced_at"].startswith("2026-12-11 03:15"))
    assert written == [4, 5]
    assert result.mode == "incremental"
    assert result.written == 2
    reqs = finding_requests(fake_dd)
    assert [(r["query"]["o"], r["query"]["offset"]) for r in reqs] == [
        ("-last_status_update,id", "0"), ("-last_status_update,id", "2")]


def test_incremental_null_timestamps_do_not_stop_paging(fake_dd):
    set_products(fake_dd, {9: 1})
    store = FakeStore(DIVISIONS)
    seed_store(store, [finding(9999, 9, 1, "2026-12-10T09:00:00Z")], NOW1)
    fake_dd.findings = ([finding(i, 9, 1, None) for i in (1, 2)]
                        + [finding(i, 9, 1, ts(i)) for i in range(3, 603)])

    result = run_incremental(settings(), client(fake_dd), store, NOW2)

    assert result.written == 602
    assert set(store.view_rows()) == set(range(1, 603)) | {9999}
    assert len(finding_requests(fake_dd)) == 2


def test_incremental_empty_store_runs_full(fake_dd):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, RECENT) for i in (1, 2, 3)]
    store = FakeStore(DIVISIONS)

    result = run_incremental(settings(), client(fake_dd), store, NOW1)

    assert result.mode == "incremental->full"
    assert result.written == 3
    assert set(store.view_rows()) == {1, 2, 3}
    assert [r["query"]["o"] for r in finding_requests(fake_dd)] == ["id"]


def test_false_positive_flip_updates_status(fake_dd):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, RECENT) for i in (1, 2, 3)]
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)

    fake_dd.findings[1]["false_p"] = True
    fake_dd.findings[1]["last_status_update"] = "2026-12-11T03:05:00Z"
    run_incremental(settings(), client(fake_dd), store, NOW2)

    view = store.view_rows()
    assert sorted(view) == [1, 2, 3]
    assert view[2]["status"] == "false_positive"
    assert view[1]["status"] == "open" and view[3]["status"] == "open"


def test_moved_product_resynced(fake_dd):
    set_products(fake_dd, {7: 1, 8: 2})
    fake_dd.findings = ([finding(i, 7, 1, OLD) for i in (1, 2, 3)]
                        + [finding(4, 8, 2, RECENT)])
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)
    assert run_incremental(settings(), client(fake_dd), store, NOW2).resynced_products == []

    move_product(fake_dd, 7, 2)  # gateway (payments) -> storefront (retail)
    fake_dd.requests.clear()
    result = run_incremental(settings(), client(fake_dd), store, NOW3)

    assert result.resynced_products == [7]
    rows7 = [r for r in store.view_rows().values() if r["product_id"] == 7]
    assert len(rows7) == 3
    assert all((r["product_suite"], r["division"]) == ("storefront", "retail") for r in rows7)
    assert not [r for r in store.view_rows().values()
                if r["product_id"] == 7 and r["division"] == "payments"]
    assert {"o": "id", "test__engagement__product": "7"}.items() <= finding_requests(
        fake_dd)[-1]["query"].items()


def test_mapping_change_resyncs(fake_dd):
    set_products(fake_dd, {5: 3, 8: 2})
    fake_dd.findings = ([finding(i, 5, 3, OLD) for i in (1, 2)]
                        + [finding(4, 8, 2, RECENT)])
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)

    store.division_map_data["billing"] = "platform"
    result = run_incremental(settings(), client(fake_dd), store, NOW2)

    assert result.resynced_products == [5]
    rows5 = [r for r in store.view_rows().values() if r["product_id"] == 5]
    assert sorted(r["finding_id"] for r in rows5) == [1, 2]
    assert {r["division"] for r in rows5} == {"platform"}


def test_unmapped_reported(fake_dd, caplog):
    set_products(fake_dd, {6: 4, 9: 1})
    fake_dd.findings = ([finding(i, 6, 4, RECENT) for i in (1, 2, 3)]
                        + [finding(4, 9, 1, RECENT)])
    store = FakeStore(DIVISIONS)

    with caplog.at_level(logging.WARNING, logger="dd_sync"):
        result = run_full(settings(), client(fake_dd), store, NOW1)

    view = store.view_rows()
    assert [view[i]["division"] for i in (1, 2, 3)] == ["", "", ""]
    assert view[4]["division"] == "payments"
    assert result.unmapped == {"legacy-tools": 3}
    warnings = [(r.name, r.levelno, r.getMessage()) for r in caplog.records]
    assert warnings == [("dd_sync", logging.WARNING, "unmapped product suites: {'legacy-tools': 3}")]

    # stored ('legacy-tools', '') equals the expected state: no endless re-sync
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="dd_sync"):
        again = run_incremental(settings(), client(fake_dd), store, NOW2)
    assert again.resynced_products == []


# --- full -------------------------------------------------------------------------------

def test_full_tombstones_deleted(fake_dd):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, RECENT) for i in range(1, 11)]
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)

    del fake_dd.findings[2]  # id 3 deleted in DefectDojo
    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.mode == "full"
    assert result.tombstoned == 1
    assert 3 not in store.view_rows()
    assert sorted(store.view_rows()) == [1, 2] + list(range(4, 11))


def _hundred_live(fake_dd):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, RECENT) for i in range(1, 101)]
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)
    assert store.live_count() == 100
    return store


def test_full_guard_zero_results(fake_dd):
    store = _hundred_live(fake_dd)
    fake_dd.findings = []

    with pytest.raises(GuardError, match=r"\b0\b.*\b100\b"):
        run_full(settings(), client(fake_dd), store, NOW2)

    assert [r for r in store.rows if r["is_deleted"]] == []
    assert store.live_count() == 100


def test_full_guard_threshold(fake_dd):
    store = _hundred_live(fake_dd)
    fake_dd.findings = fake_dd.findings[:79]
    with pytest.raises(GuardError, match=r"\b79\b.*\b100\b"):
        run_full(settings(), client(fake_dd), store, NOW2)
    assert [r for r in store.rows if r["is_deleted"]] == []

    fake_dd.findings.append(finding(80, 9, 1, RECENT))
    result = run_full(settings(), client(fake_dd), store, NOW3)
    assert result.tombstoned == 20
    assert sorted(store.view_rows()) == list(range(1, 81))


def test_full_guard_ignores_duplicates(fake_dd):
    store = _hundred_live(fake_dd)
    for f in fake_dd.findings[79:]:  # 21 now flagged duplicate: only 79 non-duplicates seen
        f["duplicate"] = True
    with pytest.raises(GuardError):
        run_full(settings(), client(fake_dd), store, NOW2)


def test_full_empty_everywhere_ok(fake_dd):
    store = FakeStore(DIVISIONS)
    result = run_full(settings(), client(fake_dd), store, NOW1)
    assert (result.mode, result.fetched, result.written, result.tombstoned) == ("full", 0, 0, 0)
    assert store.rows == []


def test_full_error_midway_no_tombstones(fake_dd):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, RECENT) for i in (1, 2, 3, 4, 5)]
    store = FakeStore(DIVISIONS)
    seed_store(store, fake_dd.findings + [finding(77, 9, 1, RECENT)], NOW1)  # 77: gone from DD
    fake_dd.fail_after_pages = 1
    fake_dd.status_on_fail = 500

    with pytest.raises(requests.HTTPError):
        run_full(settings(page_size=2), client(fake_dd, 2), store, NOW2)

    view = store.view_rows()
    assert sorted(fid for fid, r in view.items() if r["synced_at"].startswith("2026-12-11 03:15")) == [1, 2]
    assert [r for r in store.rows if r["is_deleted"]] == []
    assert 77 in view


def test_duplicate_flagged_later_is_hidden(fake_dd):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, RECENT) for i in (1, 2, 3)]
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)

    fake_dd.findings[0]["duplicate"] = True
    fake_dd.findings[0]["active"] = False
    fake_dd.findings[0]["last_status_update"] = "2026-12-11T03:05:00Z"
    run_incremental(settings(), client(fake_dd), store, NOW2)

    assert sorted(store.view_rows()) == [2, 3]


# --- fix round 1 (R9-R11) -----------------------------------------------------------------

def detail_requests(fake):
    return [r["path"] for r in fake.requests
            if r["path"].startswith("/api/v2/findings/") and r["path"] != "/api/v2/findings/"]


def test_full_deletion_between_pages_not_tombstoned(fake_dd):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, RECENT) for i in range(1, 11)]
    store = FakeStore(DIVISIONS)
    run_full(settings(page_size=3), client(fake_dd, 3), store, NOW1)

    fake_dd.findings = [f for f in fake_dd.findings if f["id"] != 9]  # deleted before the run

    start = fake_dd.pages_served

    def delete_2_after_page_1(served):
        if served == start + 1:
            fake_dd.findings = [f for f in fake_dd.findings if f["id"] != 2]

    fake_dd.after_page = delete_2_after_page_1
    fake_dd.requests.clear()
    result = run_full(settings(page_size=3), client(fake_dd, 3), store, NOW2)

    # id 4 shifted from offset 3 to 2 and was never returned, but it still exists
    assert result.tombstoned == 1
    assert sorted(detail_requests(fake_dd)) == ["/api/v2/findings/4/", "/api/v2/findings/9/"]
    assert 4 in store.view_rows()
    assert 9 not in store.view_rows()

    fake_dd.after_page = None
    again = run_full(settings(page_size=3), client(fake_dd, 3), store, NOW3)
    assert again.tombstoned == 1
    assert sorted(store.view_rows()) == [1, 3, 4, 5, 6, 7, 8, 10]


def test_full_confirmation_error_no_tombstones(fake_dd):
    set_products(fake_dd, {9: 1})
    fake_dd.findings = [finding(i, 9, 1, RECENT) for i in range(1, 11)]
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)
    del fake_dd.findings[0]
    fake_dd.status_on_detail = 500

    with pytest.raises(requests.HTTPError):
        run_full(settings(), client(fake_dd), store, NOW2)

    assert [r for r in store.rows if r["is_deleted"]] == []
    assert sorted(store.view_rows()) == list(range(1, 11))


def test_incremental_error_midway_writes_nothing(fake_dd):
    set_products(fake_dd, {9: 1})
    store = FakeStore(DIVISIONS)
    seed_store(store, [finding(9999, 9, 1, "2026-12-10T09:00:00Z")], NOW1)
    before = store.max_last_status_update()
    fake_dd.findings = [finding(i, 9, 1, ts(i)) for i in range(1, 6)]
    fake_dd.fail_after_pages = 1
    fake_dd.status_on_fail = 500

    with pytest.raises(requests.HTTPError):
        run_incremental(settings(page_size=2), client(fake_dd, 2), store, NOW2)

    assert store.max_last_status_update() == before
    assert len(store.rows) == 1


def test_incremental_future_timestamp_does_not_pin_watermark(fake_dd):
    set_products(fake_dd, {9: 1})
    store = FakeStore(DIVISIONS)
    seed_store(store, [finding(9999, 9, 1, "2027-06-01T00:00:00Z")], NOW1)  # clock skew
    fake_dd.findings = [finding(1, 9, 1, "2026-12-11T02:50:00Z"),  # NOW2 - 25 min
                        finding(2, 9, 1, "2026-12-11T02:40:00Z")]  # NOW2 - 35 min

    result = run_incremental(settings(), client(fake_dd), store, NOW2)

    assert result.written == 1
    assert 1 in store.view_rows() and 2 not in store.view_rows()


def test_resync_skips_ids_written_this_run(fake_dd):
    set_products(fake_dd, {7: 1, 8: 2})
    fake_dd.findings = ([finding(i, 7, 1, OLD) for i in (1, 2)]
                        + [finding(3, 7, 1, RECENT), finding(4, 8, 2, RECENT)])
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)

    move_product(fake_dd, 7, 2)
    result = run_incremental(settings(), client(fake_dd), store, NOW2)

    assert result.resynced_products == [7]
    this_run = [r["finding_id"] for r in store.rows if r["synced_at"].startswith("2026-12-11 03:15")]
    assert sorted(this_run) == [1, 2, 3, 4]  # 3 written once, by the incremental pass
    assert {r["division"] for r in store.view_rows().values() if r["product_id"] == 7} == {"retail"}


def test_resync_returning_nothing_warns(fake_dd, caplog):
    set_products(fake_dd, {7: 2, 8: 2})
    store = FakeStore(DIVISIONS)
    seed_store(store, [finding(1, 7, 1, OLD)], NOW1)  # stored as gateway/payments
    fake_dd.findings = [finding(4, 8, 2, RECENT)]  # product 7 now has no findings in DD

    with caplog.at_level(logging.WARNING, logger="dd_sync"):
        result = run_incremental(settings(), client(fake_dd), store, NOW2)

    assert result.resynced_products == [7]
    msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(msgs) == 1 and "product 7" in msgs[0]


def test_product_missing_from_defectdojo_skipped(fake_dd):
    set_products(fake_dd, {9: 1})
    store = FakeStore(DIVISIONS)
    seed_store(store, [finding(1, 50, 1, OLD)], NOW1)  # product 50 deleted in DD
    fake_dd.findings = [finding(2, 9, 1, RECENT)]

    result = run_incremental(settings(), client(fake_dd), store, NOW2)

    assert result.resynced_products == []
    assert not [r for r in finding_requests(fake_dd) if "test__engagement__product" in r["query"]]
    assert 1 in store.view_rows()


def test_resync_failure_propagates_and_retries_next_run(fake_dd):
    set_products(fake_dd, {7: 2, 8: 2})
    store = FakeStore(DIVISIONS)
    seed_store(store, [finding(i, 7, 1, OLD) for i in (1, 2)]  # stored as payments
               + [finding(4, 8, 2, RECENT)], NOW1)
    fake_dd.findings = [finding(i, 7, 2, OLD) for i in (1, 2)] + [finding(4, 8, 2, RECENT)]
    fake_dd.fail_after_pages = 1  # the incremental page succeeds, the re-sync page fails
    fake_dd.status_on_fail = 500

    with pytest.raises(requests.HTTPError):
        run_incremental(settings(), client(fake_dd), store, NOW2)
    assert {store.view_rows()[i]["division"] for i in (1, 2)} == {"payments"}

    fake_dd.fail_after_pages = None
    result = run_incremental(settings(), client(fake_dd), store, NOW3)
    assert result.resynced_products == [7]
    assert {store.view_rows()[i]["division"] for i in (1, 2)} == {"retail"}


# --- R13: a 404 from a product the sync user cannot see is not a deletion --------------

INVISIBLE_MSG = "findings in products not visible to the sync user were not tombstoned"


def _two_products_live(fake_dd):
    """Products 9 (gateway) and 7 (storefront), findings 1-10 in 9 and 11-20 in 7."""
    set_products(fake_dd, {9: 1, 7: 2})
    fake_dd.findings = ([finding(i, 9, 1, RECENT) for i in range(1, 11)]
                        + [finding(i, 7, 2, RECENT) for i in range(11, 21)])
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)
    assert store.live_count() == 20
    return store


def _warnings(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]


def test_full_404_in_visible_product_tombstoned(fake_dd, caplog):
    store = _two_products_live(fake_dd)
    fake_dd.findings = [f for f in fake_dd.findings if f["id"] != 3]

    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.tombstoned == 1
    assert 3 not in store.view_rows()
    assert not [m for m in _warnings(caplog) if INVISIBLE_MSG in m]


def test_full_404_in_invisible_product_kept_and_warned_once(fake_dd, caplog):
    store = _two_products_live(fake_dd)
    # The sync user lost its global role and product 7: it vanishes from /products/ and
    # its findings 404.
    fake_dd.global_role = None
    fake_dd.products = [p for p in fake_dd.products if p["id"] != 7]
    fake_dd.findings = [f for f in fake_dd.findings if f["id"] in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                                                                  11, 12, 13, 14, 15, 16, 17, 18)]

    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.tombstoned == 0
    assert [r for r in store.rows if r["is_deleted"]] == []
    assert {19, 20} <= set(store.view_rows())
    msgs = [m for m in _warnings(caplog) if INVISIBLE_MSG in m]
    assert len(msgs) == 1 and msgs[0].startswith("2 ")
    assert "global Reader (DefectDojo 2.x) or staff status (3.x)" in msgs[0]


def test_full_404_mixed_visible_and_invisible(fake_dd, caplog):
    store = _two_products_live(fake_dd)
    fake_dd.global_role = None
    fake_dd.products = [p for p in fake_dd.products if p["id"] != 7]
    gone = {3, 4, 19}  # 3, 4 deleted in visible product 9; 19 hidden in invisible product 7
    fake_dd.findings = [f for f in fake_dd.findings if f["id"] not in gone]

    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.tombstoned == 2
    assert not {3, 4} & set(store.view_rows())
    assert 19 in store.view_rows()
    assert sorted(r["finding_id"] for r in store.rows if r["is_deleted"]) == [3, 4]
    msgs = [m for m in _warnings(caplog) if INVISIBLE_MSG in m]
    assert len(msgs) == 1 and msgs[0].startswith("1 ")


def test_fake_store_product_ids_of():
    store = FakeStore(DIVISIONS)
    seed_store(store, [finding(1, 9, 1, OLD), finding(2, 7, 2, OLD)], NOW1)
    seed_store(store, [finding(1, 8, 1, OLD)], NOW2)  # moved: latest version wins
    assert store.product_ids_of({1, 2, 3}) == {1: 8, 2: 7}
    assert store.product_ids_of(set()) == {}


# --- R15: with a global role, a 404 is a deletion even when the product is gone ----------

NO_GLOBAL_MSG = "does not see every product"


def _product_with_two(fake_dd):
    """Product 9: findings 1-10; product 7: findings 11-12 (small, so the guard passes)."""
    set_products(fake_dd, {9: 1, 7: 2})
    fake_dd.findings = ([finding(i, 9, 1, RECENT) for i in range(1, 11)]
                        + [finding(i, 7, 2, RECENT) for i in (11, 12)])
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)
    return store


def _delete_product_7(fake_dd):
    fake_dd.products = [p for p in fake_dd.products if p["id"] != 7]  # cascades to findings
    fake_dd.findings = [f for f in fake_dd.findings if f["id"] not in (11, 12)]


def test_full_global_role_tombstones_deleted_product(fake_dd, caplog):
    store = _product_with_two(fake_dd)
    _delete_product_7(fake_dd)

    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.tombstoned == 2
    assert sorted(store.view_rows()) == list(range(1, 11))
    assert not [m for m in _warnings(caplog) if INVISIBLE_MSG in m or NO_GLOBAL_MSG in m]
    assert [r["path"] for r in fake_dd.requests].count("/api/v2/user_profile/") == 1


def test_full_no_global_role_keeps_deleted_product_and_warns(fake_dd, caplog):
    store = _product_with_two(fake_dd)
    _delete_product_7(fake_dd)
    fake_dd.global_role = None

    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.tombstoned == 0
    assert {11, 12} <= set(store.view_rows())
    msgs = _warnings(caplog)
    assert len([m for m in msgs if NO_GLOBAL_MSG in m]) == 1
    counts = [m for m in msgs if INVISIBLE_MSG in m]
    assert len(counts) == 1 and counts[0].startswith("2 ")


def test_full_v3_not_staff_keeps_deleted_product_and_warns(fake_dd, caplog):
    store = _product_with_two(fake_dd)
    _delete_product_7(fake_dd)
    fake_dd.v3 = True  # 3.x: no roles; the sync user is not staff

    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.tombstoned == 0
    assert {11, 12} <= set(store.view_rows())
    msgs = _warnings(caplog)
    first = [m for m in msgs if NO_GLOBAL_MSG in m]
    assert len(first) == 1 and "staff" in first[0]
    counts = [m for m in msgs if INVISIBLE_MSG in m]
    assert len(counts) == 1 and counts[0].startswith("2 ") and "staff" in counts[0]


def test_full_v3_staff_tombstones_deleted_product(fake_dd, caplog):
    store = _product_with_two(fake_dd)
    _delete_product_7(fake_dd)
    fake_dd.v3 = True
    fake_dd.is_staff = True

    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.tombstoned == 2
    assert sorted(store.view_rows()) == list(range(1, 11))
    assert not [m for m in _warnings(caplog) if INVISIBLE_MSG in m or NO_GLOBAL_MSG in m]


def test_full_2_40_staff_without_global_role_keeps_deleted_product(fake_dd, caplog):
    """On 2.40 staff is not a way to see everything: findings are kept, as before."""
    store = _product_with_two(fake_dd)
    _delete_product_7(fake_dd)
    fake_dd.global_role = None
    fake_dd.is_staff = True

    result = run_full(settings(), client(fake_dd), store, NOW2)

    assert result.tombstoned == 0
    assert {11, 12} <= set(store.view_rows())


def test_full_no_candidates_skips_user_profile(fake_dd):
    store = _product_with_two(fake_dd)
    fake_dd.requests.clear()
    run_full(settings(), client(fake_dd), store, NOW2)
    assert "/api/v2/user_profile/" not in [r["path"] for r in fake_dd.requests]


def test_full_user_profile_error_no_tombstones(fake_dd):
    store = _product_with_two(fake_dd)
    _delete_product_7(fake_dd)
    fake_dd.status_on_user_profile = 500

    with pytest.raises(requests.HTTPError):
        run_full(settings(), client(fake_dd), store, NOW2)
    assert [r for r in store.rows if r["is_deleted"]] == []


# --- ambiguous product_suites mapping (fail closed) -------------------------------------

AMBIGUOUS_MSG = "maps to more than one division"


def _errors(caplog):
    return [r.getMessage() for r in caplog.records
            if r.name == "dd_sync" and r.levelno == logging.ERROR]


def test_ambiguous_suite_fails_closed_and_logs_error(fake_dd, caplog):
    set_products(fake_dd, {5: 3, 9: 1})
    fake_dd.findings = ([finding(i, 5, 3, RECENT) for i in (1, 2)]
                        + [finding(4, 9, 1, RECENT)])
    # billing has two product_suites rows with different divisions
    store = FakeStore(dict(DIVISIONS, billing=["enterprise", "platform"]))

    with caplog.at_level(logging.WARNING, logger="dd_sync"):
        run_full(settings(), client(fake_dd), store, NOW1)

    view = store.view_rows()
    assert view[1]["division"] == "" and view[2]["division"] == ""  # leadership only
    assert view[4]["division"] == "payments"                         # unaffected
    errors = _errors(caplog)
    assert len(errors) == 1
    assert AMBIGUOUS_MSG in errors[0]
    assert "'billing'" in errors[0] and "['enterprise', 'platform']" in errors[0]


def test_duplicate_rows_same_division_not_ambiguous(fake_dd, caplog):
    set_products(fake_dd, {5: 3})
    fake_dd.findings = [finding(1, 5, 3, RECENT)]
    store = FakeStore(dict(DIVISIONS, billing=["enterprise", "enterprise"]))

    with caplog.at_level(logging.WARNING, logger="dd_sync"):
        run_full(settings(), client(fake_dd), store, NOW1)

    assert store.view_rows()[1]["division"] == "enterprise"
    assert _errors(caplog) == []


def test_ambiguous_suite_move_detection_does_not_flap(fake_dd, caplog):
    set_products(fake_dd, {5: 3, 9: 1})
    fake_dd.findings = ([finding(i, 5, 3, OLD) for i in (1, 2)]
                        + [finding(4, 9, 1, RECENT)])  # RECENT sets the watermark
    store = FakeStore(DIVISIONS)
    run_full(settings(), client(fake_dd), store, NOW1)
    assert store.view_rows()[1]["division"] == "enterprise"

    # an admin inserts a second row for billing before deleting the old one
    store.add_mapping_row("billing", "platform")
    with caplog.at_level(logging.WARNING, logger="dd_sync"):
        first = run_incremental(settings(), client(fake_dd), store, NOW2)
    assert first.resynced_products == [5]  # enterprise -> '' once
    assert {r["division"] for r in store.view_rows().values() if r["product_id"] == 5} == {""}
    assert len(_errors(caplog)) == 1  # once per run, not per finding or per product

    caplog.clear()
    fake_dd.requests.clear()
    with caplog.at_level(logging.WARNING, logger="dd_sync"):
        second = run_incremental(settings(), client(fake_dd), store, NOW3)
    assert second.resynced_products == []
    assert not [r for r in finding_requests(fake_dd)
                if r["query"].get("test__engagement__product") == "5"]
    assert len(_errors(caplog)) == 1
