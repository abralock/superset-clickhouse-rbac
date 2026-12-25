"""The seeded DefectDojo, 2.40 or 3.x (make defectdojo-up defectdojo-seed) has the
expected shape, users and permissions. Needs the DefectDojo stack up."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest
import requests

MUTATES_DEFECTDOJO = True  # see conftest.py: dev/CI DefectDojo only
API = os.environ.get("DD_API_URL", "http://defectdojo-nginx:8080").rstrip("/")
SEED = os.path.join(os.path.dirname(__file__), "..", "..", "defectdojo", "seed.py")
SUITES = {"gateway", "billing", "fraud", "storefront", "loyalty", "erp", "hr-portal",
          "ci-cd", "observability", "identity", "warehouse", "ml-platform", "legacy-tools"}
TEST_TYPES = {"Trivy Scan", "Semgrep JSON Report", "Gitleaks Scan", "Checkov Scan",
              "Dependency Check Scan"}
COUNTED = ["product_types", "products", "engagements", "tests", "findings", "users"]
ROLE_COUNTED = ["global_roles", "product_type_members"]  # 2.40 only; 3.x has no roles


def session_for(username: str, password_var: str) -> requests.Session:
    """Token session; takes the env var NAME so tracebacks never show the password."""
    r = requests.post(API + "/api/v2/api-token-auth/",
                      json={"username": username, "password": os.environ[password_var]},
                      timeout=60)
    assert r.status_code == 200, "login %s: HTTP %d" % (username, r.status_code)
    s = requests.Session()
    s.headers["Authorization"] = "Token " + r.json()["token"]
    return s


def get(s: requests.Session, path: str, **params) -> dict:
    r = s.get(API + path, params=params, timeout=120)
    r.raise_for_status()
    return r.json()


def all_results(s: requests.Session, path: str, **params) -> list:
    out, offset = [], 0
    while True:
        body = get(s, path, limit=500, offset=offset, **params)
        out.extend(body["results"])
        if not body.get("next") or not body["results"]:
            return out
        offset += len(body["results"])


def v3(s: requests.Session) -> bool:
    """3.x has no roles: 404. Any other error says nothing about the version."""
    r = s.get(API + "/api/v2/roles/", timeout=60)
    if r.status_code == 404:
        return True
    r.raise_for_status()
    return False


def counts(s: requests.Session) -> dict:
    names = COUNTED if v3(s) else COUNTED + ROLE_COUNTED
    out = {name: get(s, "/api/v2/%s/" % name, limit=1)["count"] for name in names}
    if v3(s):  # membership lives on the users and the Product Types
        users = {u["username"]: (u["is_staff"], u["id"]) for u in all_results(s, "/api/v2/users/")}
        out["staff"] = sorted(n for n, (staff, _) in users.items() if staff)
        out["members"] = {t["name"]: sorted(t["authorized_users"])
                          for t in all_results(s, "/api/v2/product_types/")}
    return out


@pytest.fixture(scope="module")
def admin():
    return session_for(os.environ["DD_ADMIN_USER"], "DD_ADMIN_PASSWORD")


def test_seed_counts(admin):
    names = {t["name"] for t in get(admin, "/api/v2/product_types/", limit=100)["results"]}
    assert SUITES <= names, "missing product types: %s" % sorted(SUITES - names)

    total = get(admin, "/api/v2/findings/", limit=1)["count"]
    assert 1900 <= total <= 2100, total

    type_names = {t["id"]: t["name"] for t in all_results(admin, "/api/v2/test_types/")}
    findings = get(admin, "/api/v2/findings/", limit=500, o="id")["results"]
    found_by = {type_names[i] for f in findings for i in f["found_by"]}
    assert found_by == TEST_TYPES


def test_seed_layout(admin):
    """One Product per repo, named `<suite>:<repo>`; its Engagement is the source system."""
    types = {t["id"]: t["name"] for t in all_results(admin, "/api/v2/product_types/")
             if t["name"] in SUITES}
    products = {p["id"]: p for p in all_results(admin, "/api/v2/products/")
                if p["prod_type"] in types and "e2e-throwaway" not in p["name"]}
    assert products
    bad = [p["name"] for p in products.values()
           if not p["name"].startswith(types[p["prod_type"]] + ":")]
    assert not bad, bad[:5]
    per_product = {}
    for e in all_results(admin, "/api/v2/engagements/"):
        if e["product"] in products:
            per_product.setdefault(e["product"], []).append(e["name"])
    assert set(per_product) == set(products)
    assert {tuple(names) for names in per_product.values()} == {("gitlab",), ("azure",)}
    assert all(e["deduplication_on_engagement"] for e in all_results(admin, "/api/v2/engagements/")
               if e["product"] in products)


def test_seed_idempotent(admin):
    before = counts(admin)
    assert before["findings"] > 0, "DefectDojo is not seeded yet (run make defectdojo-seed)"
    out = subprocess.run([sys.executable, SEED], capture_output=True, text=True, timeout=1800)
    assert out.returncode == 0, out.stderr[-2000:]
    assert counts(admin) == before
    summary = out.stdout.strip().splitlines()[-1]
    assert summary.startswith("seeded product_types=13 "), summary
    for secret in ("DD_ADMIN_PASSWORD", "DD_SYNC_PASSWORD", "DD_DEMO_USER_PASSWORD"):
        assert os.environ[secret] not in out.stdout + out.stderr


def test_dd_sync_user_sees_all(admin):
    sync = session_for(os.environ["DD_SYNC_USER"], "DD_SYNC_PASSWORD")
    admin_count = get(admin, "/api/v2/findings/", limit=1)["count"]
    assert admin_count > 0
    assert get(sync, "/api/v2/findings/", limit=1)["count"] == admin_count


def test_payments_manager_scoped():
    pm = session_for("payments_manager", "DD_DEMO_USER_PASSWORD")
    findings = all_results(pm, "/api/v2/findings/", related_fields="true")
    assert len(findings) > 0
    suites = {f["related_fields"]["test"]["engagement"]["product"]["prod_type"]["name"]
              for f in findings}
    assert suites <= {"gateway", "billing", "fraud"}, suites


@pytest.mark.parametrize("username, password_var, expected", [
    (os.environ.get("DD_ADMIN_USER", "admin"), "DD_ADMIN_PASSWORD", True),  # superuser, no global role
    (os.environ.get("DD_SYNC_USER", "dd_sync"), "DD_SYNC_PASSWORD", True),  # global Reader (2.40) or staff (3.x)
    ("payments_manager", "DD_DEMO_USER_PASSWORD", False),                   # product type member only
])
def test_sees_everything_real_defectdojo(username, password_var, expected):
    from dd_sync.defectdojo import DefectDojoClient
    from dd_sync.http import make_session

    token = session_for(username, password_var).headers["Authorization"].split(" ", 1)[1]
    assert DefectDojoClient(API, token, make_session(True)).sees_everything() is expected


def test_seed_membership_v3(admin):
    """3.x only: dd_sync is staff, the managers are members of exactly their suites, and the
    seed keeps members it did not add (here: the admin added to one suite by hand)."""
    if not v3(admin):
        pytest.skip("DefectDojo 2.40: roles, not authorized_users")
    users = {u["username"]: u for u in all_results(admin, "/api/v2/users/")}
    assert users[os.environ["DD_SYNC_USER"]]["is_staff"] is True
    assert users["payments_manager"]["is_staff"] is False
    types = {t["name"]: t for t in all_results(admin, "/api/v2/product_types/")}
    member_of = lambda name: {n for n, t in types.items() if users[name]["id"] in t["authorized_users"]}
    assert member_of("payments_manager") == {"gateway", "billing", "fraud"}
    assert member_of("retail_manager") == {"storefront", "loyalty"}

    extra = users[os.environ["DD_ADMIN_USER"]]["id"]
    pt = types["erp"]
    assert extra not in pt["authorized_users"]
    admin.patch(API + "/api/v2/product_types/%d/" % pt["id"],
                json={"authorized_users": pt["authorized_users"] + [extra]}, timeout=60)
    try:
        out = subprocess.run([sys.executable, SEED], capture_output=True, text=True, timeout=1800)
        assert out.returncode == 0, out.stderr[-2000:]
        after = get(admin, "/api/v2/product_types/%d/" % pt["id"])["authorized_users"]
        assert extra in after
    finally:
        admin.patch(API + "/api/v2/product_types/%d/" % pt["id"],
                    json={"authorized_users": pt["authorized_users"]}, timeout=60)
