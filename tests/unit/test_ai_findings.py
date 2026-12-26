"""defectdojo/ai_findings.py: stable IDs for AI scan findings. Invented data only."""
from __future__ import annotations

import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "defectdojo"))

from ai_findings import ScanError, finding_id, main, read_scan  # noqa: E402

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


def test_route_without_method_and_root():
    assert finding_id("Missing SSO", {"file": "a.py", "route": "/"}, 1) == "missing-sso|ANY|/"


def test_moved_handler_keeps_the_route_id():
    assert finding_id("Missing SSO", route(), 1) == finding_id("Missing SSO", dict(route(), file="b.py"), 1)


@pytest.mark.parametrize("name", ["DB_PASSWORD", "spring.datasource.password", "users[0].api-key", "_x",
                                  "oauth2ClientSecretForProduction"])
def test_ordinary_names_are_accepted(name):
    assert finding_id("T", item(name=name), 1).endswith("|" + name)


@pytest.mark.parametrize("secret", SECRETS)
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
