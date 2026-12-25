"""UI smoke test of the DefectDojo images behind docker-compose.defectdojo.yml (upstream or hardened).

What a manager does after clicking a dashboard link: log in through the web form, open the
pages, get the CSS/JS the pages reference (served by nginx from the static volume), mark a
finding false positive through the close form. Plus a scan import, waited for until the
imported findings are visible through the API (post-processing on the upgraded libraries),
not only until the HTTP 201.

Needs the DefectDojo stack up and seeded (make defectdojo-up defectdojo-seed). Targets are
picked at run time (a gateway finding); every change is undone in `finally`: the imported
Test is deleted, the finding marked false positive is a throwaway created for the test and
deleted afterwards. No sync runs here, so ClickHouse never sees any of it.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import pytest
import requests

from dd import TIMEOUT, dd_admin, dd_login

MUTATES_DEFECTDOJO = True  # see conftest.py: dev/CI DefectDojo only
BASE = os.environ["DD_API_URL"].rstrip("/")
REPORT = Path(__file__).resolve().parents[1] / "fixtures" / "defectdojo-smoke-report.json"
SCAN_TYPE = "Generic Findings Import"
SUITE = "gateway"  # payments_manager is Writer (2.40) / a member (3.x) of it (defectdojo/seed.py)
MANAGER = "payments_manager"
IMPORT_TIMEOUT = 120
# DefectDojo's 500 page (dojo/templates/500.html, "Server Error") and Django's debug page.
ERROR_MARKERS = ("Server Error", "Traceback (most recent call last)", "Exception Value:")

# Page paths; {placeholders} are filled from the `ids` fixture (picked at run time).
PRODUCT = "/product/{product}"
ENGAGEMENT = "/engagement/{engagement}"
TEST = "/test/{test}"
FINDING = "/finding/{finding}"
CLOSE_FORM = "/finding/{finding}/close"


# ---------------------------------------------------------------- HTML helpers

class Page(HTMLParser):
    """The forms (fields as a browser would submit them) and static asset URLs of one page."""

    def __init__(self, text: str):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.assets: list[str] = []
        self._select = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "link" and "stylesheet" in a.get("rel", "").split() and a.get("href"):
            self.assets.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.assets.append(a["src"])
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "fields": {}, "names": set()})
        elif tag == "option" and self._select:
            fields = self.forms[-1]["fields"]
            if fields[self._select] is None or "selected" in a:
                fields[self._select] = a.get("value", "")
        elif tag in ("input", "textarea", "select") and self.forms and a.get("name"):
            self._field(tag, a)

    def _field(self, tag, a):
        form = self.forms[-1]
        form["names"].add(a["name"])  # every field, checked or not
        if tag == "select":
            self._select = a["name"]
            form["fields"][a["name"]] = None  # first option unless one is selected
        elif tag == "textarea":
            form["fields"][a["name"]] = ""
        else:
            kind = a.get("type", "text").lower()
            if kind in ("submit", "button", "image", "reset", "file"):
                return
            if kind in ("checkbox", "radio") and "checked" not in a:
                return
            form["fields"][a["name"]] = a.get("value", "on" if kind == "checkbox" else "")

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = None

    def form_with(self, field: str) -> dict:
        found = [f for f in self.forms if field in f["fields"]]
        assert found, "no form with a %r field" % field
        form = found[0]
        form["fields"] = {k: ("" if v is None else v) for k, v in form["fields"].items()}
        return form


def assert_page_ok(r: requests.Response, what: str):
    assert r.status_code == 200, "%s: HTTP %d" % (what, r.status_code)
    assert urlsplit(r.url).path != "/login", "%s: redirected to the login page" % what
    for marker in ERROR_MARKERS:
        assert marker not in r.text, "%s: page contains %r" % (what, marker)


def ui_login(username: str, password: str) -> tuple[requests.Session, requests.Response]:
    """Log in through the HTML form (CSRF token + session cookie), like a browser."""
    s = requests.Session()
    r = s.get(BASE + "/login", timeout=TIMEOUT)
    assert r.status_code == 200, "GET /login: HTTP %d" % r.status_code
    form = Page(r.text).form_with("password")
    assert "csrfmiddlewaretoken" in form["fields"], "login form has no CSRF token"
    data = dict(form["fields"], username=username, password=password)
    r = s.post(urljoin(r.url, form["action"]), data=data, timeout=TIMEOUT)
    return s, r


# ---------------------------------------------------------------- fixtures

@pytest.fixture(scope="module")
def dd():
    return dd_admin()


@pytest.fixture(scope="module")
def web():
    s, r = ui_login(os.environ["DD_ADMIN_USER"], os.environ["DD_ADMIN_PASSWORD"])
    assert urlsplit(r.url).path == "/dashboard", "admin UI login failed: ended at %s" % r.url
    return s


@pytest.fixture(scope="module")
def gateway(dd):
    found = [t for t in dd.get_json("product_types/", name=SUITE)["results"] if t["name"] == SUITE]
    assert found, "product type %r missing: is DefectDojo seeded (make defectdojo-seed)?" % SUITE
    return found[0]["id"]


@pytest.fixture(scope="module")
def ids(dd, gateway):
    """A seeded gateway finding and its Test, Engagement and Product."""
    findings = dd.get_json("findings/", test__engagement__product__prod_type=gateway,
                           o="id", limit=1)["results"]
    assert findings, "no %s finding: is DefectDojo seeded?" % SUITE
    f = findings[0]
    test = dd.get_json("tests/%d/" % f["test"])
    engagement = dd.get_json("engagements/%d/" % test["engagement"])
    return {"finding": f["id"], "test": test["id"], "engagement": engagement["id"],
            "product": engagement["product"]}


def wait_for(what: str, check, timeout: float = IMPORT_TIMEOUT, every: float = 2.0):
    deadline = time.monotonic() + timeout
    while True:
        last = check()
        if last is True:
            return
        if time.monotonic() > deadline:
            raise AssertionError("%s: not reached after %ds (last: %r)" % (what, timeout, last))
        time.sleep(every)


# ---------------------------------------------------------------- tests

def test_ui_login():
    s, r = ui_login(os.environ["DD_ADMIN_USER"], os.environ["DD_ADMIN_PASSWORD"])
    assert r.history and r.history[0].status_code == 302, "login POST did not redirect"
    assert urlsplit(r.url).path == "/dashboard", "login ended at %s, not /dashboard" % r.url
    assert_page_ok(r, "dashboard after login")
    assert "sessionid" in s.cookies


def test_static_asset_served(web):
    """Every stylesheet/script the login page references is served (nginx + static volume)."""
    r = web.get(BASE + "/login", timeout=TIMEOUT)
    assert r.status_code == 200
    assets = [urljoin(r.url, a) for a in Page(r.text).assets]
    local = [a for a in assets if urlsplit(a).netloc == urlsplit(BASE).netloc]
    assert any(urlsplit(a).path.endswith(".css") for a in local), "no local stylesheet: %s" % assets
    assert any(urlsplit(a).path.endswith(".js") for a in local), "no local script: %s" % assets
    bad = []
    for url in local:
        a = requests.get(url, timeout=TIMEOUT)
        if a.status_code != 200 or not a.content or "text/html" in a.headers.get("content-type", ""):
            bad.append("%s: HTTP %d, %d bytes, %s" % (urlsplit(url).path, a.status_code,
                                                      len(a.content), a.headers.get("content-type")))
    assert not bad, "static assets not served:\n" + "\n".join(bad)


@pytest.mark.parametrize("path", ["/dashboard", "/product/type", "/product", "/finding/open",
                                  PRODUCT, ENGAGEMENT, TEST, FINDING, CLOSE_FORM])
def test_page_ok(web, ids, path):
    url = BASE + path.format(**ids)
    assert_page_ok(web.get(url, timeout=TIMEOUT), url)


def test_import_scan(dd, ids):
    """Import a Generic Findings report into a gateway engagement; wait until its findings show."""
    report = json.loads(REPORT.read_text())
    # Already in DefectDojo's title case (Finding.save() title-cases titles), so they compare equal.
    titles = {f["title"] for f in report["findings"]}
    assert len(titles) == 3 and all(t.startswith("SMOKE-") for t in titles)
    engagement = dd.get_json("engagements/%d/" % ids["engagement"])  # a gateway engagement
    test_id, fids = None, []
    try:
        r = dd.call("POST", "import-scan/", data={
            "scan_type": SCAN_TYPE, "engagement": engagement["id"], "active": "true",
            "verified": "false", "minimum_severity": "Info", "close_old_findings": "false",
            "test_title": "SMOKE import %s" % uuid.uuid4().hex[:8],
        }, files={"file": (REPORT.name, REPORT.read_bytes(), "application/json")})
        assert r.status_code == 201, "import-scan: HTTP %d %s" % (r.status_code, r.text[:500])
        test_id = r.json()["test_id"]

        def imported():
            got = dd.get_json("findings/", test=test_id, title="SMOKE-", limit=10)["results"]
            fids[:] = [f["id"] for f in got]
            return True if {f["title"] for f in got} == titles else sorted(f["title"] for f in got)

        wait_for("the 3 imported SMOKE- findings visible through the API", imported)
        test = dd.get_json("tests/%d/" % test_id)
        assert test["engagement"] == engagement["id"]
    finally:
        if test_id is not None:
            dd.call("DELETE", "tests/%d/" % test_id, ok=(404,))

            def gone():
                left = [p for p in ["tests/%d/" % test_id] + ["findings/%d/" % f for f in fids]
                        if dd.call("GET", p, ok=(404,)).status_code != 404]
                return True if not left else left

            wait_for("imported test %d and its findings deleted" % test_id, gone)


def test_false_positive_via_ui(dd, ids):
    """payments_manager (Writer on gateway on 2.40, member of it on 3.x) marks a finding false
    positive with the close form."""
    test = dd.get_json("tests/%d/" % ids["test"])  # a gateway Test (the filter names differ on 3.x)
    finding = dd.post_json("findings/", {
        "test": test["id"], "found_by": [test["test_type"]],
        "title": "SMOKE-ui throwaway %s" % uuid.uuid4().hex[:8], "severity": "Low",
        "numerical_severity": "S3", "date": date.today().isoformat(), "active": True,
        "verified": False, "description": "Created and deleted by test_defectdojo_smoke.py",
    })
    fid = finding["id"]
    try:
        s, r = ui_login(MANAGER, os.environ["DD_DEMO_USER_PASSWORD"])
        assert urlsplit(r.url).path == "/dashboard", "%s UI login failed: %s" % (MANAGER, r.url)
        # The manager also sees the finding through the API (same permission check as the UI).
        mine = dd_login(MANAGER, os.environ["DD_DEMO_USER_PASSWORD"])
        assert mine.get_json("findings/%d/" % fid)["id"] == fid

        url = BASE + CLOSE_FORM.format(finding=fid)
        r = s.get(url, timeout=TIMEOUT)
        assert_page_ok(r, "close form")
        form = Page(r.text).form_with("entry")
        assert {"csrfmiddlewaretoken", "entry", "false_p"} <= form["names"], form["names"]
        data = dict(form["fields"], entry="SMOKE: false positive, set through the UI form",
                    false_p="on")
        r = s.post(urljoin(url, form["action"]), data=data, timeout=TIMEOUT,
                   allow_redirects=False)
        assert r.status_code == 302, "close POST: HTTP %d %s" % (r.status_code, r.text[:500])
        assert urlsplit(r.headers["Location"]).path == "/test/%d" % test["id"], r.headers["Location"]

        after = dd.get_json("findings/%d/" % fid)
        assert after["false_p"] is True
        assert after["active"] is False
        assert after["is_mitigated"] is True
        notes = dd.get_json("findings/%d/notes/" % fid)
        assert any("SMOKE: false positive" in n["entry"] for n in notes["notes"]), notes
    finally:
        dd.call("DELETE", "findings/%d/" % fid, ok=(404,))
