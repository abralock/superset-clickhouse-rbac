"""defectdojo/ai_findings.py: stable IDs for AI scan findings. Invented data only."""
from __future__ import annotations

import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "defectdojo"))

from ai_findings import (Api, ScanError, api_from_env, finding_id, main, migrate, plan_migration,  # noqa: E402
                         read_scan, send, to_sarif)

# Invented; joined from parts so that a secret scanner does not report this file.
SECRETS = ["AKIA" + "IOSFODNN7EXAMPLE", "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789", "p@ss word!",
           "a1b2c3d4e5f6" + "a7b8c9d0e1f2", "eyJ" + "hbGciOi", "hunter2!"]


def scan(*items, **kw):
    return dict({"suite": "gateway", "repo": "shop", "source": "gitlab", "type": "Hardcoded Credential",
                 "complete": True, "findings": list(items)}, **kw)


def item(**kw):
    return dict({"file": "src/settings.py", "line": 42, "name": "DB_PASSWORD", "title": "Password in code",
                 "description": "text", "severity": "High"}, **kw)


def route(method="GET", path="/api/orders", **kw):
    data = item(method=method, route=path, title="No SSO", file="src/orders.py", line=10, **kw)
    del data["name"]
    return data


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


# ---------------------------------------------------------------- IDs and reading a scan

def test_id_ignores_line_and_wording():
    a = read_scan(scan(item()))["findings"][0]
    b = read_scan(scan(item(line=97, title="Other words", description="x",
                            file="./src\\settings.py")))["findings"][0]
    assert a["id"] == b["id"] == "hardcoded-credential|src/settings.py|DB_PASSWORD"


@pytest.mark.parametrize("path", ["/orders/{id}", "/orders/:id/", "/orders/<int:id>", "/orders/{order_id}?x=1",
                                  "orders/{id}"])
def test_route_forms_are_equal(path):
    found = finding_id("Missing SSO", {"file": "a.py", "method": "get", "route": path}, 1)
    assert found == "missing-sso|GET|/orders/{}"


@pytest.mark.parametrize("path", ["src//settings.py", "src/./settings.py", "././src/settings.py"])
def test_path_forms_are_equal(path):
    assert finding_id("T", item(file=path), 1) == "t|src/settings.py|DB_PASSWORD"


@pytest.mark.parametrize("bad", [{"name": ["A"]}, {"name": 5}, {"file": ["a.py"]}, {"route": {"a": 1}},
                                 {"route": "/a", "method": ["GET"]}])
def test_parts_of_the_id_must_be_text(bad):
    with pytest.raises(ScanError, match="finding 1"):
        read_scan(scan(item(**bad)))


def test_route_without_method_and_root():
    assert finding_id("Missing SSO", {"file": "a.py", "route": "/"}, 1) == "missing-sso|ANY|/"


def test_moved_handler_keeps_the_route_id():
    assert finding_id("Missing SSO", route(), 1) == finding_id("Missing SSO", dict(route(), file="b.py"), 1)


@pytest.mark.parametrize("name", ["DB_PASSWORD", "spring.datasource.password", "users[0].api-key", "_x",
                                  "oauth2ClientSecretForProduction"])
def test_ordinary_names_are_accepted(name):
    assert finding_id("T", item(name=name), 1).endswith("|" + name)


# Plain ids: pytest writes them into .pytest_cache, where the repo's secret scan would find the tokens.
@pytest.mark.parametrize("secret", SECRETS, ids=["aws", "github", "symbols", "random", "jwt", "short"])
def test_secret_as_name_is_refused_and_not_shown(secret, tmp_path, capsys):
    p = write(tmp_path / "s.json", scan(item(), item(name=secret)))
    assert main(["check", p, p]) == 1
    text = "".join(capsys.readouterr())
    assert "finding 2" in text
    assert secret not in text


@pytest.mark.parametrize("path", ["/builds/7/app/x.py", "C:\\app\\x.py", "../x.py", "a/../x.py", "", None])
def test_unstable_path_is_refused(path):
    with pytest.raises(ScanError, match="finding 1"):
        read_scan(scan(item(file=path)))


@pytest.mark.parametrize("line,expected", [("42", 42), ("42-45", 42), (None, None), (0, None), ("", None),
                                           ("unknown", None), (42.0, 42)])
def test_line_forms(line, expected):
    assert read_scan(scan(item(line=line)))["findings"][0]["line"] == expected


def test_same_id_is_merged():
    f, = read_scan(scan(item(line=80, severity="critical", title="Second"), item(line=42)))["findings"]
    assert (f["line"], f["severity"], f["title"]) == (42, "Critical", "Password in code")
    assert f["places"] == [("src/settings.py", 42), ("src/settings.py", 80)]


def test_merge_with_a_missing_line():
    f, = read_scan(scan(item(line=42), item(line=None), item(line=42)))["findings"]
    assert f["places"] == [("src/settings.py", None), ("src/settings.py", 42)]


@pytest.mark.parametrize("bad", [{"complete": "true"}, {"complete": False}, {"complete": 1}, {"suite": " "},
                                 {"type": "!!"}, {"findings": None}, {"findings": ["x"]}])
def test_bad_scan_is_refused(bad):
    with pytest.raises(ScanError):
        read_scan(scan(**dict({"findings": [item()]}, **bad)))


@pytest.mark.parametrize("bad", [{"severity": "urgent"}, {"severity": None}, {"title": " "}])
def test_bad_finding_is_refused_by_position(bad):
    with pytest.raises(ScanError, match="finding 2"):
        read_scan(scan(item(), item(**bad)))


def test_unnamed_and_long_ids():
    assert finding_id("T", {"file": "a.py"}, 1) == "t|a.py|unnamed"
    long_id = finding_id("T", {"file": "d/" * 400 + "a.py", "name": "X"}, 1)
    assert re.match(r"t\|sha256:[0-9a-f]{64}$", long_id)
    assert long_id != finding_id("T", {"file": "d/" * 400 + "b.py", "name": "X"}, 1)


def test_labels():
    named, = read_scan(scan(item()))["findings"]
    unnamed, = read_scan(scan(item(name="")))["findings"]
    routed, = read_scan(scan(route(path="/orders/{id}"), type="Missing SSO"))["findings"]
    assert (named["label"], unnamed["label"], routed["label"]) == ("DB_PASSWORD", None, "/orders/{}")


# ---------------------------------------------------------------- check

def test_check_prints_only_counts(tmp_path, capsys):
    old = write(tmp_path / "o", scan(item(), item(name="A"), item(name="GONE")))
    new = write(tmp_path / "n", scan(item(line=50), item(name="A"), item(name="NEW")))
    assert main(["check", old, new]) == 0
    out = capsys.readouterr().out
    assert re.findall(r"(\d+) findings", out) == ["3", "3"]
    assert re.findall(r":\s+(\d+)(?! findings)\b", out) == ["2", "1", "1", "1"]  # recognised, moved, new, gone
    assert not any(x in out for x in ("settings", "DB_PASSWORD", "GONE", "NEW"))


def test_check_refuses_scans_of_different_repos(tmp_path, capsys):
    old, new = write(tmp_path / "o", scan(item())), write(tmp_path / "n", scan(item(), repo="other"))
    assert main(["check", old, new]) == 1
    assert "repo" in capsys.readouterr().err


@pytest.mark.parametrize("content", ["{not json", "[]", None])
def test_unreadable_file_is_an_error_not_a_traceback(content, tmp_path, capsys):
    p = tmp_path / "s.json"
    if content is not None:
        p.write_text(content)
    assert main(["check", str(p), str(p)]) == 1
    assert capsys.readouterr().err.startswith("error: ")


# ---------------------------------------------------------------- send

class FakeApi(Api):
    """Answers like DefectDojo from a list of findings, and keeps every request."""

    creates = True  # an import creates the findings it does not know

    def __init__(self, findings=(), **answers):
        super().__init__("http://dojo.invalid", "token")
        self.findings = [dict({"steps_to_reproduce": None, "file_path": "src/settings.py"}, **f) for f in findings]
        self.answers = answers  # {"GET products/": [...]}: other lists
        self.calls = []

    def call(self, method, path, **kw):
        self.calls.append((method, path, kw))
        if path == "reimport-scan/":
            known = {f["unique_id_from_tool"] for f in self.findings}
            for r in json.loads(kw["files"]["file"][1])["runs"][0]["results"]:
                key, place = r["fingerprints"]["aiFinding/v1"], r["locations"][0]["physicalLocation"]
                if self.creates and key not in known:
                    self.findings.append({"id": 1000 + len(self.findings), "unique_id_from_tool": key, "active": True,
                                          "file_path": place["artifactLocation"]["uri"], "steps_to_reproduce": None,
                                          "line": place.get("region", {}).get("startLine")})
            return {"test": 34, "test_id": 34}
        if method == "GET":
            rows = self.answers.get("GET " + path, self.findings if path == "findings/" else [])
            if path == "findings/" and callable(rows):
                rows = rows(kw["params"])
            start = kw["params"]["offset"]
            page = rows[start:start + 2]  # small pages: more than one request
            return {"results": page, "next": "more" if start + 2 < len(rows) else None}
        if method == "PATCH":
            number = int(path.split("/")[1])
            for f in self.findings:
                if f["id"] == number:
                    f.update(kw["json"])
        return {}

    def sent(self, method):
        return [(path, kw.get("json")) for m, path, kw in self.calls if m == method]


ID = "hardcoded-credential|src/settings.py|"


def test_sarif_has_one_rule_and_fingerprint_per_finding():
    run, = to_sarif(read_scan(scan(item(), item(name="API_KEY", line=None, severity="Critical",
                                                description=""))))["runs"]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    key, password = run["results"]
    assert run["tool"]["driver"]["name"] == "AI Hardcoded Credential"
    assert len(rules) == 2 and all(r.startswith("hardcoded-credential-") for r in rules)
    assert [r["fingerprints"] for r in (key, password)] == [{"aiFinding/v1": ID + "API_KEY"},
                                                            {"aiFinding/v1": ID + "DB_PASSWORD"}]
    # The name goes into the description, and so into DefectDojo's hash: without it, two findings with the
    # same words are taken for one as soon as one of them is on a line where the other was first seen.
    assert rules[key["ruleId"]] == {"id": key["ruleId"], "name": key["ruleId"],
                                    "properties": {"security-severity": "Critical"}}
    assert rules[password["ruleId"]]["properties"] == {"security-severity": "High"}
    assert rules[password["ruleId"]]["fullDescription"] == {"text": "text"}
    assert password["message"] == {"text": "Password in code"}
    assert key["locations"] == [{"physicalLocation": {"artifactLocation": {"uri": "src/settings.py"}}}]
    assert password["locations"][0]["physicalLocation"]["region"] == {"startLine": 42}


@pytest.mark.parametrize("keep_missing,close", [(False, "true"), (True, "false")])
def test_send_uses_the_hierarchy(keep_missing, close):
    api = FakeApi()
    result = send(api, read_scan(scan(item())), keep_missing=keep_missing)
    method, path, kw = api.calls[0]
    assert (method, path) == ("POST", "reimport-scan/")
    assert kw["data"] == {
        "scan_type": "SARIF", "product_type_name": "gateway", "product_name": "gateway:shop",
        "engagement_name": "gitlab", "test_title": "Hardcoded Credential", "auto_create_context": "true",
        "deduplication_on_engagement": "true", "close_old_findings": close}
    report = json.loads(kw["files"]["file"][1])
    assert report["runs"][0]["results"][0]["fingerprints"] == {"aiFinding/v1": ID + "DB_PASSWORD"}
    assert result == {"sent": 1, "updated": 0, "grown": [], "test": 34}


def test_send_updates_only_what_changed():
    api = FakeApi([{"id": 1, "unique_id_from_tool": ID + "DB_PASSWORD", "line": 42},
                   {"id": 2, "unique_id_from_tool": ID + "API_KEY", "line": 50},
                   {"id": 3, "unique_id_from_tool": ID + "OLD", "line": 7}])
    result = send(api, read_scan(scan(item(line=97), item(name="API_KEY", line=50))))
    assert api.sent("PATCH") == [("findings/1/", {"line": 97})]
    assert result == {"sent": 2, "updated": 1, "grown": [], "test": 34}
    assert all(kw["params"]["test"] == 34 for m, path, kw in api.calls if m == "GET")


def test_send_keeps_the_known_line_when_the_scan_has_none():
    api = FakeApi([{"id": 1, "unique_id_from_tool": ID + "DB_PASSWORD", "line": 42}])
    send(api, read_scan(scan(item(line=None))))
    assert api.sent("PATCH") == []


def test_send_follows_a_moved_route_handler():
    api = FakeApi([{"id": 1, "unique_id_from_tool": "missing-sso|GET|/api/orders", "line": 10,
                    "file_path": "src/old.py"}])
    send(api, read_scan(scan(route(), type="Missing SSO")))
    assert api.sent("PATCH") == [("findings/1/", {"file_path": "src/orders.py"})]


def test_send_updates_places():
    api = FakeApi([{"id": 1, "unique_id_from_tool": ID + "DB_PASSWORD", "line": 42}])
    twice = read_scan(scan(item(), item(line=80)))
    places = "Reported at:\n- src/settings.py:42\n- src/settings.py:80"
    send(api, twice)
    send(api, twice)
    assert api.sent("PATCH") == [("findings/1/", {"steps_to_reproduce": places})]
    send(api, read_scan(scan(item())))
    assert api.sent("PATCH")[1:] == [("findings/1/", {"steps_to_reproduce": ""})]


@pytest.mark.parametrize("items", [[item()], [item(), item(line=80)]])
def test_send_leaves_steps_written_by_a_person(items):
    api = FakeApi([{"id": 1, "unique_id_from_tool": ID + "DB_PASSWORD", "line": 42,
                    "steps_to_reproduce": "Open the page"}])
    send(api, read_scan(scan(*items)))
    assert api.sent("PATCH") == []


@pytest.mark.parametrize("state,problem", [
    ({}, False), ({"active": False, "is_mitigated": True}, True),
    ({"active": False, "is_mitigated": True, "false_p": True}, False),
    ({"active": False, "is_mitigated": True, "risk_accepted": True}, False), ({"active": False}, False)])
def test_send_fails_when_a_sent_finding_ended_up_closed(state, problem):
    api = FakeApi([dict({"id": 1, "unique_id_from_tool": ID + "DB_PASSWORD", "line": 42}, **state)])
    if problem:
        with pytest.raises(ScanError, match="1 of the 1 findings sent"):
            send(api, read_scan(scan(item())))
    else:
        send(api, read_scan(scan(item())))


def test_send_fails_when_a_sent_finding_is_missing():
    api = FakeApi()
    api.creates = False
    with pytest.raises(ScanError, match="2 of the 2 findings sent"):
        send(api, read_scan(scan(item(), item(name="API_KEY"))))


def test_send_reports_decided_findings_with_more_places():
    def api(**kw):
        return FakeApi([dict({"id": 1, "unique_id_from_tool": ID + "DB_PASSWORD", "line": 42}, **kw)])
    twice = read_scan(scan(item(), item(line=80)))
    marked = api(false_p=True, active=False)
    assert send(marked, twice)["grown"] == [1]
    assert send(marked, twice)["grown"] == []
    assert send(marked, read_scan(scan(item(line=50), item(line=90))))["grown"] == []
    assert send(api(risk_accepted=True), twice)["grown"] == [1]
    assert send(api(active=True), twice)["grown"] == []


def test_findings_are_read_in_a_fixed_order():
    api = FakeApi()
    send(api, read_scan(scan(item())))
    assert [kw["params"]["o"] for m, path, kw in api.calls if m == "GET"] == ["id"]


def test_empty_complete_scan_is_sent():
    api = FakeApi()
    assert send(api, read_scan(scan())) == {"sent": 0, "updated": 0, "grown": [], "test": 34}
    assert json.loads(api.calls[0][2]["files"]["file"][1])["runs"][0]["results"] == []


@pytest.fixture
def server():
    """A server that answers every request with `status` and a body that must not be shown."""
    class Handler(BaseHTTPRequestHandler):
        status, seen = 400, []

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.seen.append((self.path, self.headers["Authorization"]))
            self.send_response(self.status)
            self.send_header("Location", "/login")
            self.end_headers()
            self.wfile.write(b"hunter2")

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    Handler.url = "http://127.0.0.1:%d" % httpd.server_port
    yield Handler
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.parametrize("status,shown", [(400, "HTTP 400"), (302, "HTTP 302"), (200, "not JSON")])
def test_http_error_shows_no_body(server, status, shown):
    server.status = status
    with pytest.raises(ScanError) as e:
        send(Api(server.url + "/", "t0ken"), read_scan(scan(item())))
    assert shown in str(e.value) and "reimport-scan/" in str(e.value)
    assert "hunter2" not in str(e.value) and "t0ken" not in str(e.value)
    assert server.seen[-1] == ("/api/v2/reimport-scan/", "Token t0ken")


def test_unreachable_server_is_an_error_not_a_traceback():
    with pytest.raises(ScanError, match="ConnectionError"):
        send(Api("http://127.0.0.1:9", "t0ken"), read_scan(scan(item())))


@pytest.mark.parametrize("missing", ["DD_API_URL", "DD_API_TOKEN"])
def test_missing_settings(missing, monkeypatch):
    monkeypatch.setenv("DD_API_URL", "http://dojo.invalid")
    monkeypatch.setenv("DD_API_TOKEN", "t")
    monkeypatch.setenv(missing, "")
    with pytest.raises(ScanError, match=missing):
        api_from_env()


@pytest.mark.parametrize("value,verify", [(None, True), ("true", True), ("False", False), ("/ca.pem", "/ca.pem")])
def test_verify_setting(value, verify, monkeypatch):
    monkeypatch.setenv("DD_API_URL", "http://dojo.invalid")
    monkeypatch.setenv("DD_API_TOKEN", "t")
    monkeypatch.delenv("DD_VERIFY", raising=False)
    if value:
        monkeypatch.setenv("DD_VERIFY", value)
    assert api_from_env().session.verify == verify


def test_send_command(tmp_path, monkeypatch, capsys):
    api = FakeApi([{"id": 1, "unique_id_from_tool": ID + "DB_PASSWORD", "line": 7}])
    monkeypatch.setattr("ai_findings.api_from_env", lambda: api)
    assert main(["send", write(tmp_path / "s", scan(item())), "--keep-missing"]) == 0
    assert capsys.readouterr().out == "findings sent: 1, updated: 1, DefectDojo test: 34\n"
    api.findings[0]["false_p"] = True
    main(["send", write(tmp_path / "s", scan(item(), item(line=80)))])
    assert "Look again" in capsys.readouterr().out
    assert api.calls[0][2]["data"]["close_old_findings"] == "false"
    assert main(["send", write(tmp_path / "s", scan(item(), complete=False))]) == 1
    assert len([c for c in api.calls if c[0] == "POST"]) == 2  # the partial scan sent nothing


# ---------------------------------------------------------------- migrate

def finding(number, **kw):
    return dict({"id": number, "title": "Old words", "description": "", "file_path": "src/settings.py", "line": 42,
                 "active": True, "false_p": False, "out_of_scope": False, "risk_accepted": False,
                 "date": "2026-12-26", "unique_id_from_tool": None}, **kw)


def fresh(number, name="DB_PASSWORD", **kw):
    return finding(number, unique_id_from_tool=ID + name, **kw)


FP = {"false_p": True, "active": False}
OOS = {"out_of_scope": True, "active": False}
CLOSED = {"active": False}


def plan(old, new=None, scanned=None, **kw):
    result = plan_migration(read_scan(scanned or scan(item())), old, [fresh(100)] if new is None else new, **kw)
    return {key: value for key, value in result.items() if value}


UNNAMED = "marked, but the old text does not name the issue"
NAMED = {"title": "Db_password in Code", "line": 7}  # DefectDojo stores titles in title case


def test_open_copies_are_closed():
    assert plan([finding(1), finding(2, **NAMED)]) == {"close": [(1, 100), (2, 100)]}


@pytest.mark.parametrize("state,field", [(FP, "false_p"), (OOS, "out_of_scope")])
def test_a_mark_is_copied_when_the_old_text_names_it(state, field):
    assert plan([finding(1, **dict(NAMED, **state)), finding(2, **CLOSED)]) == {"mark": [(100, field, 1)]}
    in_description = dict(state, line=7, description="found `DB_PASSWORD`")
    assert plan([finding(1, **in_description)]) == {"mark": [(100, field, 1)]}


@pytest.mark.parametrize("state", [FP, OOS, {"risk_accepted": True, "active": False}])
def test_a_mark_on_the_same_line_only_is_left_to_a_person(state):
    old = [finding(1, title="Test Key TEST_KEY Hardcoded", **state)]
    assert plan(old) == {"decide": [(UNNAMED, [1])]}
    if not state.get("risk_accepted"):
        assert "mark" in plan(old, same_commit=True)


def test_the_name_wins_over_the_line():
    scanned = scan(item(name="api_key", line=50), item(name="db_password", line=42))
    new = [fresh(100, "api_key"), fresh(101, "db_password")]
    old = finding(1, title="Hardcoded Api_key in Settings", line=42, **FP)
    assert plan([old], new, scanned) == {"mark": [(100, "false_p", 1)]}
    assert plan([old], new, scanned, same_commit=True) == {"mark": [(100, "false_p", 1)]}


def test_an_ordinary_word_is_not_a_name():
    scanned, new = scan(item(name="password")), [fresh(100, "password")]
    old = finding(1, line=7, description="The password of a test account", **FP)
    assert plan([old], new, scanned) == {"decide": [(UNNAMED, [1])]}


@pytest.mark.parametrize("title", ["DB_PASSWORD_OLD in Code", "MY_DB_PASSWORD", "x.DB_PASSWORD", "Other"])
def test_another_name_is_not_a_match(title):
    assert plan([finding(1, line=7, title=title)]) == {"decide": [("unclear", [1])]}


def orders(path="/api/orders/{id}"):
    return scan(route(path=path), type="Missing SSO"), [
        finding(100, unique_id_from_tool=finding_id("Missing SSO", route(path=path), 1))]


@pytest.mark.parametrize("title", ["GET /Api/Orders/:Order_id Has No SSO", "No SSO on GET /Api/Orders/{Id}",
                                   "No SSO: Get /Api/Orders/<Int:id>"])
def test_a_route_is_matched_in_any_form(title):
    scanned, new = orders()
    old = finding(1, file_path="src/orders.py", line=99, title=title, **FP)
    assert plan([old], new, scanned) == {"mark": [(100, "false_p", 1)]}


def test_another_route_or_method_is_not_a_match():
    scanned, new = orders()
    longer = finding(1, file_path="src/orders.py", line=99, title="No SSO on GET /Api/Orders/{X}/Items")
    assert plan([longer], new, scanned) == {"decide": [("unclear", [1])]}
    post = finding(1, file_path="src/orders.py", line=10, title="POST /Api/Orders/{Id}", **FP)
    assert plan([post], new, scanned) == {"decide": [(UNNAMED, [1])]}


def test_two_candidates_are_unclear():
    scanned, new = scan(item(), item(name="API_KEY")), [fresh(100), fresh(101, "API_KEY")]
    assert plan([finding(1, **FP)], new, scanned) == {"decide": [("unclear", [1])]}
    both = finding(1, description="DB_PASSWORD and API_KEY", **FP)
    assert plan([both], new, scanned) == {"decide": [("unclear", [1])]}


def test_other_file_is_unclear_and_closed_ones_are_not_listed():
    assert plan([finding(1, file_path="src/b.py"), finding(2, file_path="src/b.py", **CLOSED),
                 finding(3, file_path=None)]) == {"decide": [("unclear", [1, 3])]}


@pytest.mark.parametrize("states,reason", [
    ([FP, {}], "some copies marked, some open"),
    ([FP, OOS], "different marks"),
    ([{"risk_accepted": True, "active": False}, {}], "risk accepted"),
])
def test_disagreeing_copies_are_left_to_a_person(states, reason):
    old = [finding(n, **dict(NAMED, **state)) for n, state in enumerate(states, 1)]
    assert plan(old) == {"decide": [(reason, [1, 2])]}


def test_marked_wins_only_settles_marked_against_open():
    def pair(a, b):
        return plan([finding(1, **dict(NAMED, **a)), finding(2, **dict(NAMED, **b))], marked_wins=True)
    assert pair(FP, {}) == {"mark": [(100, "false_p", 1)], "close": [(2, 100)]}
    assert "decide" in pair(FP, OOS)
    assert "decide" in pair({"risk_accepted": True}, {})


def test_a_mark_is_not_copied_to_several_places():
    scanned = scan(item(), item(line=80))
    old = [finding(1, **dict(NAMED, **FP))]
    assert plan(old, scanned=scanned) == {"decide": [("the new finding has several places", [1])]}


@pytest.mark.parametrize("state", [FP, OOS, {"risk_accepted": True, "active": False}])
def test_a_decision_on_the_new_finding_stays(state):
    assert plan([finding(1, **dict(NAMED, **FP))], [fresh(100, **state)]) == {}


def test_the_earliest_found_date_is_copied():
    old = [finding(1, date="2026-05-02"), finding(2, date="2026-03-01", **CLOSED), finding(3, date=None)]
    assert plan(old)["date"] == [(100, "2026-03-01")]
    undecided = [finding(1, date="2026-05-02", **dict(NAMED, **FP)), finding(2, date="2026-06-01")]
    assert plan(undecided)["date"] == [(100, "2026-05-02")]
    assert "date" not in plan([finding(1, date="2026-12-27")])


def test_an_issue_that_was_not_sent_stops():
    with pytest.raises(ScanError, match="run send first"):
        plan([finding(1)], new=[])


def dojo(old, new):
    """Test 7 holds the old findings, test 34 the new ones; test 8 is another type."""
    api = FakeApi(old + new, **{
        "GET products/": [{"id": 1, "name": "gateway:shop-admin"}, {"id": 2, "name": "gateway:shop"}],
        "GET engagements/": [{"id": 5, "name": "gitlab-old"}, {"id": 6, "name": "gitlab"}],
        "GET tests/": [{"id": 7, "title": "Hardcoded Credential", "test_type_name": "Manual Code Review"},
                       {"id": 8, "title": "Missing SSO", "test_type_name": "Manual Code Review"},
                       {"id": 34, "title": "Hardcoded Credential",
                        "test_type_name": "AI Hardcoded Credential Scan (SARIF)"}],
        "GET findings/": lambda params: {
            7: api.findings[:len(old)], 34: api.findings[len(old):]}.get(params["test"], [])})
    return api


def test_preview_changes_nothing():
    api = dojo([finding(1, date="2026-01-01")], [fresh(100)])
    result = migrate(api, read_scan(scan(item())))
    assert (result["close"], result["date"]) == ([(1, 100)], [(100, "2026-01-01")])
    assert {method for method, _, _ in api.calls} == {"GET"}
    params = [(path, kw["params"]) for _, path, kw in api.calls]
    assert ("engagements/", {"product": 2, "name": "gitlab", "limit": 500, "offset": 0}) in params
    assert ("tests/", {"engagement": 6, "limit": 500, "offset": 0}) in params


def test_apply_marks_before_it_closes_and_a_second_run_does_nothing():
    api = dojo([finding(1, date="2026-01-01", **dict(NAMED, **FP)), finding(2, line=7, title="DB_PASSWORD")], [fresh(100)])
    migrate(api, read_scan(scan(item())), apply=True, marked_wins=True)
    writes = [(m, path, kw["json"]) for m, path, kw in api.calls if m != "GET"]
    assert writes == [
        ("PATCH", "findings/100/", {"date": "2026-01-01"}),
        ("PATCH", "findings/100/", {"false_p": True, "active": False, "verified": False}),
        ("POST", "findings/100/notes/", {"entry": "False positive carried over from finding 1"}),
        ("POST", "findings/2/close/", {"is_mitigated": True})]
    api.findings[1]["active"] = False  # what closing does
    again = migrate(api, read_scan(scan(item())), apply=True, marked_wins=True)
    assert not any(again.values())


def test_old_title_names_the_old_test():
    api = dojo([finding(1)], [fresh(100)])
    api.answers["GET tests/"][0]["title"] = "AI scan"
    with pytest.raises(ScanError, match="--old-title"):
        migrate(api, read_scan(scan(item())))
    assert migrate(api, read_scan(scan(item())), old_title="AI scan")["close"] == [(1, 100)]
    assert migrate(api, read_scan(scan(item())), old_title="Manual Code Review")["close"] == [(1, 100)]


def test_migrate_before_send_stops():
    api = dojo([finding(1)], [])
    api.answers["GET tests/"].pop()
    with pytest.raises(ScanError, match="run send first"):
        migrate(api, read_scan(scan(item())), apply=True)
    api.answers["GET products/"].pop()
    with pytest.raises(ScanError, match="run send first"):
        migrate(api, read_scan(scan(item())), apply=True)


def test_migrate_command_prints_numbers_only(tmp_path, monkeypatch, capsys):
    api = dojo([finding(1, date="2026-01-01"), finding(2, file_path="src/secret_place.py")], [fresh(100)])
    monkeypatch.setattr("ai_findings.api_from_env", lambda: api)
    path = write(tmp_path / "s", scan(item()))
    assert main(["migrate", path]) == 0
    out = capsys.readouterr().out
    assert "old findings 2: unclear" in out
    assert "old 1 -> new 100: close the old one" in out and "new 100: found date 2026-01-01" in out
    assert re.findall(r":\s{2,}(\d+)$", out, re.M) == ["0", "1", "1", "1"]  # marks, dates, closed, to decide
    assert out.endswith("Preview only. Nothing was changed. Add --apply to do it.\n")
    assert not any(x in out for x in ("settings", "secret_place", "DB_PASSWORD", "Old words"))
    assert main(["migrate", path, "--apply"]) == 0
    assert "Preview" not in capsys.readouterr().out


def test_migrate_command_shows_where_a_mark_goes(tmp_path, monkeypatch, capsys):
    api = dojo([finding(1, **dict(NAMED, **FP))], [fresh(100)])
    monkeypatch.setattr("ai_findings.api_from_env", lambda: api)
    assert main(["migrate", write(tmp_path / "s", scan(item())), "--same-commit"]) == 0
    assert "old 1 -> new 100: false positive" in capsys.readouterr().out
