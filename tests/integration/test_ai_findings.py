"""defectdojo/ai_findings.py against a real DefectDojo, 2.40 or 3.x. Invented findings only.

Every test uses a repo of its own in one throwaway Product Type, which is deleted at the end.
No sync runs here, so ClickHouse never sees any of it.
"""
from __future__ import annotations

import os
import sys
import uuid

import pytest

from dd import dd_admin

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "defectdojo"))

from ai_findings import Api, migrate, read_scan, send  # noqa: E402

MUTATES_DEFECTDOJO = True  # see conftest.py: dev/CI DefectDojo only
SUITE = "ai-" + uuid.uuid4().hex[:8]
CREDENTIAL, SSO = "Hardcoded Credential", "Missing SSO"
DECIDED = ("active", "false_p", "out_of_scope", "is_mitigated", "line", "date")


@pytest.fixture(scope="module")
def dd():
    session = dd_admin()
    yield session
    for pt in session.list("product_types/", name=SUITE):
        if pt["name"] == SUITE:
            session.call("DELETE", "product_types/%d/" % pt["id"])


@pytest.fixture(scope="module")
def api(dd):
    return Api(os.environ["DD_API_URL"], dd.headers["Authorization"].split()[1])


@pytest.fixture
def repo(request):
    return request.node.name.replace("test_", "").replace("_", "-")


def credential(name="DB_PASSWORD", line=42, **kw):
    return dict({"file": "src/settings.py", "line": line, "name": name, "title": "%s in code" % name,
                 "description": "Invented text about %s" % name, "severity": "High"}, **kw)


def sso(line=10, **kw):
    return dict({"file": "src/orders.py", "line": line, "method": "GET", "route": "/api/orders/{id}",
                 "title": "No SSO", "description": "", "severity": "Medium"}, **kw)


def scan(repo, *items, **kw):
    return read_scan(dict({"suite": SUITE, "repo": repo, "source": "gitlab", "type": CREDENTIAL,
                           "complete": True, "findings": list(items)}, **kw))


def findings(dd, test):
    """{ID: finding} of one Test; fails if two findings share an ID."""
    rows = dd.list("findings/", test=test)
    by_id = {f["unique_id_from_tool"]: f for f in rows}
    assert len(by_id) == len(rows), "one ID, several findings"
    return by_id


def by_name(dd, test, name="DB_PASSWORD"):
    return findings(dd, test)["hardcoded-credential|src/settings.py|" + name]


def test_moved_and_reworded_stays_one_finding(dd, api, repo):
    test = send(api, scan(repo, credential(severity="Critical"), credential("API_KEY", 50)))["test"]
    first = findings(dd, test)
    assert len(first) == 2
    found = by_name(dd, test)
    assert (found["severity"], found["line"], found["file_path"]) == ("Critical", 42, "src/settings.py")
    assert "Invented text about DB_PASSWORD" in found["description"]
    again = send(api, scan(repo, credential(line=97, title="Other words", description="Other text"),
                           credential("API_KEY", 105)))
    assert again == {"sent": 2, "updated": 2, "test": test}
    second = findings(dd, test)
    assert {k: f["id"] for k, f in first.items()} == {k: f["id"] for k, f in second.items()}
    assert sorted(f["line"] for f in second.values()) == [97, 105]
    assert all(f["active"] for f in second.values())


def test_false_positive_survives_a_moved_line(dd, api, repo):
    test = send(api, scan(repo, credential()))["test"]
    number = by_name(dd, test)["id"]
    dd.patch("findings/%d/" % number, {"false_p": True, "active": False, "verified": False})
    for line in (97, 98):  # twice: also after the line itself was updated
        send(api, scan(repo, credential(line=line, title="Other words")))
        found = by_name(dd, test)
        assert (found["id"], found["false_p"], found["active"], found["line"]) == (number, True, False, line)


def test_gone_then_back(dd, api, repo):
    test = send(api, scan(repo, credential(), credential("API_KEY")))["test"]
    number = by_name(dd, test)["id"]
    send(api, scan(repo, credential("API_KEY")), keep_missing=True)
    assert by_name(dd, test)["active"]
    send(api, scan(repo, credential("API_KEY")))
    gone = by_name(dd, test)
    assert (gone["active"], gone["is_mitigated"]) == (False, True)
    send(api, scan(repo, credential(line=60), credential("API_KEY")))
    back = by_name(dd, test)
    assert (back["id"], back["active"], back["is_mitigated"], back["line"]) == (number, True, False, 60)


def test_types_do_not_close_each_other(dd, api, repo):
    test = send(api, scan(repo, credential()))["test"]
    for line in (10, 20):
        other = send(api, scan(repo, sso(line), type=SSO))["test"]
        assert other != test
        assert by_name(dd, test)["active"]
    send(api, scan(repo, credential(line=43)))
    assert [f["active"] for f in findings(dd, other).values()] == [True]


def test_empty_scan_closes_only_its_type(dd, api, repo):
    test = send(api, scan(repo, credential()))["test"]
    other = send(api, scan(repo, sso(), type=SSO))["test"]
    assert send(api, scan(repo))["test"] == test
    assert not by_name(dd, test)["active"]
    assert [f["active"] for f in findings(dd, other).values()] == [True]


def test_same_variable_twice_stays_one_finding(dd, api, repo):
    test = send(api, scan(repo, credential(line=42), credential(line=80)))["test"]
    number = by_name(dd, test)["id"]
    send(api, scan(repo, credential(line=52), credential(line=90)))
    found = by_name(dd, test)
    assert (found["id"], found["line"]) == (number, 52)
    assert found["steps_to_reproduce"].split("\n")[1:] == ["- src/settings.py:52", "- src/settings.py:90"]


def test_moved_route_handler_stays_one_finding(dd, api, repo):
    test = send(api, scan(repo, sso(), type=SSO))["test"]
    (key, first), = findings(dd, test).items()
    send(api, scan(repo, sso(5, file="src/v2/orders.py", route="/api/orders/:order_id"), type=SSO))
    found = findings(dd, test)[key]
    assert (found["id"], found["file_path"], found["line"]) == (first["id"], "src/v2/orders.py", 5)


def test_migrate(dd, api, repo):
    pt = next((p["id"] for p in dd.list("product_types/", name=SUITE) if p["name"] == SUITE), None)
    pt = pt or dd.post_json("product_types/", {"name": SUITE})["id"]
    product = dd.post_json("products/", {"name": "%s:%s" % (SUITE, repo), "prod_type": pt, "description": "x"})["id"]
    engagement = dd.post_json("engagements/", {
        "name": "gitlab", "product": product, "engagement_type": "CI/CD", "status": "In Progress",
        "target_start": "2026-01-01", "target_end": "2026-12-31"})["id"]
    test_type = next(t["id"] for t in dd.list("test_types/") if t["name"] == "Manual Code Review")
    old_test = dd.post_json("tests/", {
        "engagement": engagement, "test_type": test_type, "title": CREDENTIAL,
        "target_start": "2026-01-01T00:00:00Z", "target_end": "2026-12-31T00:00:00Z"})["id"]
    names = ["OPEN_ONE", "FALSE_ONE", "SCOPE_ONE"]
    old = {}
    for n, name in enumerate(names):
        old[name] = dd.post_json("findings/", {
            "test": old_test, "found_by": [test_type], "title": "%s in code" % name, "description": "x",
            "severity": "High", "numerical_severity": "S1", "active": True, "verified": False,
            "file_path": "src/settings.py", "line": 10 + n, "date": "2026-03-0%d" % (n + 1)})["id"]
    dd.patch("findings/%d/" % old["FALSE_ONE"], {"false_p": True, "active": False})
    dd.patch("findings/%d/" % old["SCOPE_ONE"], {"out_of_scope": True, "active": False})

    # The lines moved since the old findings were made: only the name can match them.
    now = scan(repo, *[credential(name, 70 + n) for n, name in enumerate(names)])
    test = send(api, now)["test"]
    assert test != old_test
    old_before, new_before = dd.list("findings/", test=old_test), findings(dd, test)
    planned = migrate(api, now)
    assert [len(planned[k]) for k in ("mark", "date", "close", "decide")] == [2, 3, 1, 0]
    after = dd.list("findings/", test=old_test), findings(dd, test)
    assert [[f[k] for k in DECIDED] for f in old_before] == [[f[k] for k in DECIDED] for f in after[0]]
    assert {i: [f[k] for k in DECIDED] for i, f in new_before.items()} == \
        {i: [f[k] for k in DECIDED] for i, f in after[1].items()}

    migrate(api, now, apply=True)
    send(api, scan(repo, *[credential(name, 170 + n, title="Other words") for n, name in enumerate(names)]))
    state = {name: by_name(dd, test, name) for name in names}
    assert {name: [f[k] for k in DECIDED if k != "is_mitigated"] for name, f in state.items()} == {
        "OPEN_ONE": [True, False, False, 170, "2026-03-01"],
        "FALSE_ONE": [False, True, False, 171, "2026-03-02"],
        "SCOPE_ONE": [False, False, True, 172, "2026-03-03"]}
    assert not any(f["active"] for f in dd.list("findings/", test=old_test))
    notes = dd.get_json("findings/%d/notes/" % state["FALSE_ONE"]["id"])["notes"]
    assert [n["entry"] for n in notes] == ["False positive carried over from finding %d" % old["FALSE_ONE"]]
    assert not any(migrate(api, now, apply=True).values())
