from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import requests

from dd_sync.config import Settings
from dd_sync.defectdojo import DefectDojoClient
from dd_sync.http import make_session

FIXTURE = json.loads((Path(__file__).parent.parent / "fixtures" / "finding_open.json").read_text())


def make_findings(n, product_id=9):
    out = []
    for i in range(1, n + 1):
        f = copy.deepcopy(FIXTURE)
        f["id"] = i
        f["last_status_update"] = "2026-12-02T09:%02d:00Z" % (i % 60)
        f["related_fields"]["test"]["engagement"]["product"]["id"] = product_id
        out.append(f)
    return out


def client(fake, page_size=500, token="abc"):
    return DefectDojoClient(fake.url + "/", token, make_session(True, backoff_factor=0), page_size)


def finding_requests(fake):
    return [r for r in fake.requests if r["path"] == "/api/v2/findings/"]


def test_pages_until_next_is_null(fake_dd):
    fake_dd.findings = make_findings(1203)
    pages = list(client(fake_dd).iter_finding_pages("id"))
    assert [len(p) for p in pages] == [500, 500, 203]
    reqs = finding_requests(fake_dd)
    assert len(reqs) == 3
    assert all(r["query"]["related_fields"] == "true" for r in reqs)
    assert [r["query"]["offset"] for r in reqs] == ["0", "500", "1000"]
    assert all(r["query"]["limit"] == "500" for r in reqs)
    assert [f["id"] for p in pages for f in p] == list(range(1, 1204))


def test_null_last_status_update_sorts_first(fake_dd):
    fs = make_findings(3)
    fs[1]["last_status_update"] = None
    fake_dd.findings = fs
    ids = [f["id"] for p in client(fake_dd).iter_finding_pages("-last_status_update") for f in p]
    assert ids == [2, 3, 1]


def test_token_header(fake_dd):
    fake_dd.findings = make_findings(1)
    list(client(fake_dd).iter_finding_pages("id"))
    assert fake_dd.requests[0]["headers"]["Authorization"] == "Token abc"


def _settings(**kw):
    base = dict(dd_api_url="", dd_token=None, dd_user="u", dd_password="p",
                dd_public_url="", ch_url="", ch_user="", ch_password="")
    base.update(kw)
    return Settings(**base)


def test_login_with_password(fake_dd):
    fake_dd.findings = make_findings(2)
    c = DefectDojoClient.from_settings(_settings(dd_api_url=fake_dd.url))
    pages = list(c.iter_finding_pages("id"))
    assert len(pages[0]) == 2
    logins = [r for r in fake_dd.requests if r["path"] == "/api/v2/api-token-auth/"]
    assert len(logins) == 1
    assert json.loads(logins[0]["body"]) == {"username": "u", "password": "p"}


def test_from_settings_uses_token_without_login(fake_dd):
    c = DefectDojoClient.from_settings(_settings(dd_api_url=fake_dd.url, dd_token="abc"))
    list(c.iter_finding_pages("id"))
    assert not [r for r in fake_dd.requests if r["method"] == "POST"]


def test_retry_then_raise(fake_dd):
    fake_dd.fail_after_pages = 0
    fake_dd.status_on_fail = 503
    with pytest.raises(requests.HTTPError):
        list(client(fake_dd).iter_finding_pages("id"))
    assert len(finding_requests(fake_dd)) == 4


def test_401_not_retried(fake_dd):
    fake_dd.fail_after_pages = 0
    fake_dd.status_on_fail = 401
    with pytest.raises(requests.HTTPError):
        list(client(fake_dd).iter_finding_pages("id"))
    assert len(finding_requests(fake_dd)) == 1


def test_product_filter_param(fake_dd):
    fake_dd.findings = make_findings(3, 7) + [dict(f, id=100 + f["id"]) for f in make_findings(2, 8)]
    pages = list(client(fake_dd).iter_finding_pages("id", product_id=7))
    assert sum(len(p) for p in pages) == 3
    assert finding_requests(fake_dd)[0]["query"]["test__engagement__product"] == "7"


def test_products_and_product_types_paginated(fake_dd):
    fake_dd.products = [{"id": i, "name": "p%d" % i, "prod_type": i % 3 + 1} for i in range(1, 8)]
    fake_dd.product_types = [{"id": i, "name": "t%d" % i} for i in range(1, 4)]
    c = client(fake_dd, page_size=3)
    assert c.products() == {i: ("p%d" % i, i % 3 + 1) for i in range(1, 8)}
    assert c.product_types() == {1: "t1", 2: "t2", 3: "t3"}


def test_comma_ordering_breaks_ties_by_id(fake_dd):
    fs = make_findings(4)
    for f in fs:
        f["last_status_update"] = "2026-12-02T09:00:00Z"
    fs[2]["last_status_update"] = None
    fake_dd.findings = list(reversed(fs))
    pages = client(fake_dd, page_size=2).iter_finding_pages("-last_status_update,id")
    assert [f["id"] for p in pages for f in p] == [3, 1, 2, 4]
    assert finding_requests(fake_dd)[0]["query"]["o"] == "-last_status_update,id"


def test_finding_exists_200_and_404(fake_dd):
    fake_dd.findings = make_findings(2)
    c = client(fake_dd)
    assert c.finding_exists(2) is True
    assert c.finding_exists(3) is False
    detail = [r for r in fake_dd.requests if r["path"].startswith("/api/v2/findings/")]
    assert [r["path"] for r in detail] == ["/api/v2/findings/2/", "/api/v2/findings/3/"]
    assert all(r["headers"]["Authorization"] == "Token abc" for r in detail)


def test_finding_exists_5xx_raises(fake_dd):
    fake_dd.findings = make_findings(1)
    fake_dd.status_on_detail = 500
    with pytest.raises(requests.HTTPError):
        client(fake_dd).finding_exists(1)
    assert len([r for r in fake_dd.requests if r["path"] == "/api/v2/findings/1/"]) == 4  # retried


def test_finding_exists_401_raises(fake_dd):
    fake_dd.findings = make_findings(1)
    with pytest.raises(requests.HTTPError):
        client(fake_dd, token="wrong").finding_exists(1)


def test_sees_everything_true(fake_dd):
    assert client(fake_dd).sees_everything() is True  # fake default: 2.40 with global Reader
    assert [r["path"] for r in fake_dd.requests] == ["/api/v2/user_profile/"]
    assert fake_dd.requests[0]["headers"]["Authorization"] == "Token abc"


@pytest.mark.parametrize("global_role", [None, {"id": 3, "user": 2, "group": None, "role": None}])
def test_sees_everything_false(fake_dd, global_role):
    fake_dd.global_role = global_role
    assert client(fake_dd).sees_everything() is False


@pytest.mark.parametrize("global_role", [None, "absent"])
def test_sees_everything_superuser_true(fake_dd, global_role):
    """A superuser sees every Product even without a global role (e.g. the admin)."""
    fake_dd.global_role = global_role
    fake_dd.is_superuser = True
    assert client(fake_dd).sees_everything() is True


def test_sees_everything_absent_key_false(fake_dd):
    fake_dd.global_role = "absent"
    assert client(fake_dd).sees_everything() is False


def test_sees_everything_v3_staff_true(fake_dd):
    fake_dd.v3 = True
    fake_dd.is_staff = True
    assert client(fake_dd).sees_everything() is True


def test_sees_everything_v3_superuser_true(fake_dd):
    fake_dd.v3 = True
    fake_dd.is_superuser = True
    assert client(fake_dd).sees_everything() is True


def test_sees_everything_v3_plain_user_false(fake_dd):
    fake_dd.v3 = True
    assert client(fake_dd).sees_everything() is False


@pytest.mark.parametrize("value", ["yes", "true", 1, [True], None])
def test_sees_everything_v3_staff_must_be_true_itself(fake_dd, value):
    fake_dd.profile_override = {"user": {"is_staff": value}, "user_contact_info": None}
    assert client(fake_dd).sees_everything() is False


def test_sees_everything_2_40_staff_without_global_role_false(fake_dd):
    """On 2.40 is_staff does not widen what the API returns: it must not count."""
    fake_dd.global_role = None
    fake_dd.is_staff = True
    assert client(fake_dd).sees_everything() is False


def test_sees_everything_2_40_staff_key_absent_but_members_present_false(fake_dd):
    """No `global_role` key, but `product_member` shows this is 2.x, not 3.x."""
    fake_dd.global_role = "absent"
    fake_dd.is_staff = True
    assert client(fake_dd).sees_everything() is False


@pytest.mark.parametrize("body", [[], {"user": None}, {"user": "x"}, {}])
def test_sees_everything_odd_body_false(fake_dd, body):
    """Uncertain answers are False: findings are kept."""
    fake_dd.profile_override = body
    assert client(fake_dd).sees_everything() is False


def test_sees_everything_5xx_raises(fake_dd):
    fake_dd.status_on_user_profile = 503
    with pytest.raises(requests.HTTPError):
        client(fake_dd).sees_everything()


def test_sees_everything_401_raises(fake_dd):
    with pytest.raises(requests.HTTPError):
        client(fake_dd, token="wrong").sees_everything()
