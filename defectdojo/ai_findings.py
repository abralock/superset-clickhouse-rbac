"""Keep an issue reported by an AI scan the same DefectDojo finding when lines or wording change.

Your scan script writes one JSON file per repo and type and calls this file instead of creating
findings itself. The ID of a finding is made here, from the type, the file and the variable name
(or the HTTP method and route), never from the line, the AI's wording or a secret value.

  python ai_findings.py check OLD.json NEW.json    compare two scans of a repo; prints only counts
  python ai_findings.py send SCAN.json             import a scan (- reads standard input)
  python ai_findings.py migrate SCAN.json          once per repo and type, after the first send: move
                                                   the decisions on old findings to the new ones

`send` and `migrate` need DD_API_URL and DD_API_TOKEN; DD_VERIFY is true (default), false or a CA bundle path.
Guide: docs/AI_FINDINGS.md. Works with DefectDojo 2.40 and 3.6, on Python 3.8+.
Messages never show a name, title, route, file path, token or server answer: a finding is named by
its position in the scan file (1 = first) or by its DefectDojo number.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import sys

import requests

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]  # most severe first
MAX_ID = 500  # length of DefectDojo's unique_id_from_tool
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,99}")
PLACES = "Reported at:"  # marks a steps_to_reproduce written by this file
TOKEN_PREFIXES = ("AKIA", "ASIA", "ghp_", "gho_", "ghs_", "github_pat_", "glpat-", "sk-", "xox", "eyJ")
ROUTE_PARAMETER = re.compile(r"\{[^{}/]*\}|<[^<>/]*>|(?<=/):[^/]+")


class ScanError(Exception):
    """An expected problem; the message is safe to print."""


# ---------------------------------------------------------------- IDs

def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _text(value) -> str:
    return "" if value is None else str(value).strip()


def _clean_path(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/")) if path else ""


def _path(item: dict, position: int) -> str:
    for key in ("file", "name", "method", "route"):  # str() of a list would become part of an ID
        if not isinstance(item.get(key), (str, type(None))):
            raise ScanError("finding %d: '%s' must be text" % (position, key))
    path = _text(item.get("file")).replace("\\", "/")
    if not path or path.startswith("/") or re.match(r"[A-Za-z]:", path) or ".." in path.split("/"):
        raise ScanError("finding %d: 'file' must be a path from the root of the repo" % position)
    return _clean_path(path)


def _looks_like_token(name: str) -> bool:
    if name.startswith(TOKEN_PREFIXES):
        return True
    return any(len(re.findall(r"[0-9]", run)) >= 3 and re.search(r"[A-Za-z]", run)
               for run in re.findall(r"[A-Za-z0-9]{20,}", name))


def _label(item: dict, position: int):
    """The part of the ID a person would recognise: the normalised route or the name; None if unnamed."""
    route = _text(item.get("route"))
    if route:
        route = "/" + route.split("?")[0].split("#")[0].strip("/")
        return ROUTE_PARAMETER.sub("{}", route)
    name = _text(item.get("name"))
    if name and (not NAME.fullmatch(name) or _looks_like_token(name)):
        raise ScanError("finding %d: 'name' does not look like the name of a variable or key. "
                        "Send the name, never the secret value" % position)
    return name or None


def _method(item: dict) -> str:
    return _text(item.get("method")).upper() or "ANY"


def finding_id(type_name: str, item: dict, position: int) -> str:
    slug, path, label = _slug(type_name), _path(item, position), _label(item, position)
    if _text(item.get("route")):
        parts = [slug, _method(item), label]
    else:
        parts = [slug, path, label or "unnamed"]
    full = "|".join(parts)
    if len(full) <= MAX_ID:
        return full
    return "%s|sha256:%s" % (slug, hashlib.sha256(full.encode("utf-8")).hexdigest())


# ---------------------------------------------------------------- reading a scan

def _line(value):
    match = re.match(r"\s*([0-9]+)", _text(value))
    return int(match.group(1)) or None if match else None


def _severity(item: dict, position: int) -> str:
    severity = _text(item.get("severity")).capitalize()
    if severity not in SEVERITIES:
        raise ScanError("finding %d: 'severity' must be one of %s" % (position, ", ".join(SEVERITIES)))
    return severity


def _place_order(place):
    return place[0], place[1] or 0


def read_scan(data: dict) -> dict:
    """Check a scan and give every finding its ID. Findings with the same ID become one."""
    if not isinstance(data, dict):
        raise ScanError("the scan file must hold one JSON object")
    if data.get("complete") is not True:
        raise ScanError("the scan is not marked \"complete\": true. Nothing is sent from a failed or "
                        "partial scan, because findings missing from it would be closed")
    scan = {key: _text(data.get(key)) for key in ("suite", "repo", "source", "type")}
    for key, value in scan.items():
        if not value or (key == "type" and not _slug(value)):
            raise ScanError("the scan has no usable '%s'" % key)
    if not isinstance(data.get("findings"), list):
        raise ScanError("'findings' must be a list (empty if the scan found nothing)")

    groups = {}
    for position, item in enumerate(data["findings"], 1):
        if not isinstance(item, dict):
            raise ScanError("finding %d: must be a JSON object" % position)
        title = " ".join(_text(item.get("title")).split())
        if not title:
            raise ScanError("finding %d: 'title' is missing" % position)
        found = {"place": (_path(item, position), _line(item.get("line"))), "title": title,
                 "description": _text(item.get("description")), "severity": _severity(item, position),
                 "label": _label(item, position), "method": _method(item) if _text(item.get("route")) else None}
        groups.setdefault(finding_id(scan["type"], item, position), []).append(found)

    scan["findings"] = []
    for key in sorted(groups):
        same = sorted(groups[key], key=lambda f: _place_order(f["place"]))
        first = same[0]
        scan["findings"].append({
            "id": key, "label": first["label"], "method": first["method"], "file": first["place"][0], "line": first["place"][1],
            "title": first["title"], "description": first["description"],
            "severity": min((f["severity"] for f in same), key=SEVERITIES.index),
            "places": sorted({f["place"] for f in same}, key=_place_order)})
    return scan


def load_scan(path: str) -> dict:
    try:
        if path == "-":
            data = json.load(sys.stdin)
        else:
            with open(path, encoding="utf-8-sig") as f:
                data = json.load(f)
    except OSError as e:
        raise ScanError("cannot read the scan file: %s" % type(e).__name__)
    except ValueError:  # not JSON, or not UTF-8; the parser's message could quote the file
        raise ScanError("the scan file is not valid JSON")
    return read_scan(data)


# ---------------------------------------------------------------- check

def compare(old: dict, new: dict) -> dict:
    a = {f["id"]: f["places"] for f in old["findings"]}
    b = {f["id"]: f["places"] for f in new["findings"]}
    both = a.keys() & b.keys()
    return {"recognised": len(both), "moved": sum(a[key] != b[key] for key in both),
            "new": len(b.keys() - both), "gone": len(a.keys() - both)}


def _check(args) -> None:
    old, new = load_scan(args.old), load_scan(args.new)
    for key in ("suite", "repo", "source", "type"):
        if old[key] != new[key]:
            raise ScanError("the two scans have a different '%s'" % key)
    counts = compare(old, new)
    print("scan 1: %d findings    scan 2: %d findings" % (len(old["findings"]), len(new["findings"])))
    print("same finding, recognised: %8d" % counts["recognised"])
    print("same finding, line moved: %8d  (included above)" % counts["moved"])
    print("new:                      %8d" % counts["new"])
    print("gone:                     %8d" % counts["gone"])


# ---------------------------------------------------------------- DefectDojo

class Api:
    """The DefectDojo API v2. Errors never quote the server's answer: it can repeat what was sent."""

    def __init__(self, base: str, token: str, verify=True):
        self.base = base.rstrip("/") + "/api/v2/"
        self.session = requests.Session()
        self.session.verify = verify

        def sign(request):  # an auth function, so that a ~/.netrc entry cannot replace the token
            request.headers["Authorization"] = "Token " + token
            return request
        self.session.auth = sign

    def call(self, method: str, path: str, timeout: int = 60, **kw) -> dict:
        try:
            r = self.session.request(method, self.base + path, timeout=timeout, allow_redirects=False, **kw)
        except (requests.RequestException, OSError) as e:  # OSError: a CA bundle that does not exist
            raise ScanError("%s %s: %s" % (method, path, type(e).__name__)) from None
        if not 200 <= r.status_code < 300:
            raise ScanError("%s %s: HTTP %d" % (method, path, r.status_code))
        try:
            return r.json() if r.content else {}
        except ValueError:
            raise ScanError("%s %s: the answer is not JSON" % (method, path)) from None

    def list(self, path: str, **params) -> list:
        rows = []
        while True:
            body = self.call("GET", path, params=dict(params, limit=500, offset=len(rows)))
            rows.extend(body["results"])
            if not body.get("next") or not body["results"]:
                return rows

    def findings_of(self, test: int) -> list:
        """In a fixed order: by default equal rows can swap between two pages, and one would be missed."""
        return self.list("findings/", test=test, o="id")


def api_from_env() -> Api:
    for name in ("DD_API_URL", "DD_API_TOKEN"):
        if not os.environ.get(name):
            raise ScanError("set %s" % name)
    verify = os.environ.get("DD_VERIFY") or "true"
    return Api(os.environ["DD_API_URL"], os.environ["DD_API_TOKEN"],
               {"true": True, "false": False}.get(verify.lower(), verify))


# ---------------------------------------------------------------- send

def tool_name(type_name: str) -> str:
    """One tool name per type. With a shared name, the first import of one type closes the open
    findings of the others on DefectDojo 2.40."""
    return "AI " + type_name


def to_sarif(scan: dict) -> dict:
    """One rule per finding: DefectDojo takes a finding's severity and long text from its rule.

    The rule's name matters. DefectDojo accepts the ID **or** a hash of title, line, file and description
    as the same finding, and the hash is never renewed when a line moves. Two findings with the same words
    would be taken for one as soon as one is on a line where the other was first seen: a real issue would
    be closed, or hidden behind a false positive. The name goes into the description and keeps them apart."""
    rules, results = [], []
    for f in scan["findings"]:
        rule_id = "%s-%s" % (_slug(scan["type"]), hashlib.sha256(f["id"].encode("utf-8")).hexdigest()[:12])
        rule = {"id": rule_id, "name": rule_id, "properties": {"security-severity": f["severity"]}}
        if f["description"]:
            rule["fullDescription"] = {"text": f["description"]}
        rules.append(rule)
        place = {"artifactLocation": {"uri": f["file"]}}
        if f["line"]:
            place["region"] = {"startLine": f["line"]}
        results.append({"ruleId": rule["id"], "message": {"text": f["title"]},
                        "locations": [{"physicalLocation": place}], "fingerprints": {"aiFinding/v1": f["id"]}})
    return {"version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": tool_name(scan["type"]), "rules": rules}}, "results": results}]}


MARKS = {"false_p": "False positive", "out_of_scope": "Out of scope"}


def _decided(f: dict) -> bool:
    return any(f.get(mark) for mark in MARKS) or bool(f.get("risk_accepted"))


def _changes(found: dict, existing: dict) -> dict:
    """What a re-import leaves as it was. Never a status: that belongs to DefectDojo and its users."""
    wanted = {"file_path": found["file"]}
    if found["line"]:
        wanted["line"] = found["line"]
    steps = existing.get("steps_to_reproduce") or ""
    if steps and not steps.startswith(PLACES):
        pass  # a person wrote it
    elif len(found["places"]) > 1:
        wanted["steps_to_reproduce"] = "\n- ".join(
            [PLACES] + ["%s:%s" % place if place[1] else place[0] for place in found["places"]])
    elif steps:
        wanted["steps_to_reproduce"] = ""
    return {key: value for key, value in wanted.items() if existing.get(key) != value}


def send(api: Api, scan: dict, keep_missing: bool = False) -> dict:
    answer = api.call("POST", "reimport-scan/", timeout=300, files={
        "file": ("ai-findings.sarif", json.dumps(to_sarif(scan)), "application/json")}, data={
        "scan_type": "SARIF", "product_type_name": scan["suite"],
        "product_name": "%s:%s" % (scan["suite"], scan["repo"]), "engagement_name": scan["source"],
        "test_title": scan["type"], "auto_create_context": "true", "deduplication_on_engagement": "true",
        "close_old_findings": "false" if keep_missing else "true"})
    test = answer.get("test_id") or answer.get("test")
    found = {f["id"]: f for f in scan["findings"]}
    updated, grown, arrived = 0, [], set()
    for existing in api.findings_of(test) if found else []:
        wanted = found.get(existing["unique_id_from_tool"])
        if not wanted:
            continue
        if _decided(existing) or not existing.get("is_mitigated"):
            arrived.add(wanted["id"])
        steps = existing.get("steps_to_reproduce") or ""
        known_places = steps.count("\n- ") if steps.startswith(PLACES) else 1
        if _decided(existing) and len(wanted["places"]) > known_places:
            grown.append(existing["id"])
        changes = _changes(wanted, existing)
        if changes:
            api.call("PATCH", "findings/%d/" % existing["id"], json=changes)
            updated += 1
    if len(arrived) < len(found):
        raise ScanError("%d of the %d findings sent are missing or closed in DefectDojo test %s. "
                        "Look at that test before you rely on it" % (len(found) - len(arrived), len(found), test))
    return {"sent": len(found), "updated": updated, "grown": grown, "test": test}


def _send(args) -> None:
    result = send(api_from_env(), load_scan(args.scan), keep_missing=args.keep_missing)
    print("findings sent: %(sent)d, updated: %(updated)d, DefectDojo test: %(test)s" % result)
    if result["grown"]:
        print("Look again: these findings have a decision (such as false positive), and now the same issue is in "
              "more places: %s" % ", ".join(map(str, result["grown"])))


# ---------------------------------------------------------------- migrate

def _mentions(text: str, label: str) -> bool:
    """Does the text hold the label as a whole? DB_PASSWORD is not in DB_PASSWORD_OLD or x.DB_PASSWORD."""
    if label.startswith("/"):
        pattern = re.escape(label).replace(re.escape("{}"), r"(?:\{[^{}/]*\}|<[^<>/]*>|:\w+)")
        return re.search(r"(?<![\w}>/.-])" + pattern + r"(?!/?[\w{<:-]|\.\w)", text) is not None
    return re.search(r"(?<![\w.-])" + re.escape(label) + r"(?![\w\[-]|\.\w)", text) is not None


def _names(text: str, title: str, f: dict) -> tuple:
    """(does the old text hold the label, does that identify the issue)"""
    label = f["label"]
    if not label:
        return False, False
    # DefectDojo stores titles in title case: "GET /Api/Orders/{Id} Has No SSO".
    mentioned = _mentions(text, label) or _mentions(title.lower(), label.lower())
    if f["method"]:
        both = "%s\n%s" % (text, title.upper())
        certain = f["method"] != "ANY" and re.search(r"\b%s\b" % re.escape(f["method"]), both) is not None
    else:
        certain = not (label.isalpha() and label in (label.lower(), label.upper(), label.capitalize()))
    return mentioned, mentioned and certain  # an ordinary word such as `password` is in many texts


def _match(old: dict, scan: dict, same_commit: bool) -> tuple:
    """(ID or None, is it certain) for one old finding."""
    path, line = _clean_path(old.get("file_path") or ""), old.get("line") or 0
    certain, on_line, possible = [], [], []
    for f in scan["findings"]:
        if path not in [place[0] for place in f["places"]]:
            continue
        mentioned, identified = _names(old.get("description") or "", old.get("title") or "", f)
        if identified:
            certain.append(f["id"])
        if (path, line) in f["places"]:
            on_line.append(f["id"])
        if mentioned or (path, line) in f["places"]:
            possible.append(f["id"])
    if not certain and same_commit:
        certain = on_line
    if certain:
        return (certain[0], True) if len(certain) == 1 else (None, False)
    return (possible[0], False) if len(possible) == 1 else (None, False)


def plan_migration(scan: dict, old: list, new: list, marked_wins: bool = False, same_commit: bool = False) -> dict:
    """What to change so that the new findings take over from the old ones. Changes nothing itself.

    A decision hides a finding, so it is copied only if the old text names the variable or the method and
    route. The same line is not enough: another issue can be there by now."""
    plan = {"date": [], "mark": [], "close": [], "decide": []}
    pairs, unclear, unnamed = {}, [], []
    for f in sorted(old, key=lambda f: f["id"]):
        key, certain = _match(f, scan, same_commit)
        if key and (certain or not _decided(f)):
            pairs.setdefault(key, []).append(f)
        elif key:
            unnamed.append(f["id"])
        elif f["active"] or _decided(f):
            unclear.append(f["id"])
    if unclear:
        plan["decide"].append(("unclear", unclear))
    if unnamed:
        plan["decide"].append(("marked, but the old text does not name the issue", unnamed))

    current = {f["unique_id_from_tool"]: f for f in new}
    places = {f["id"]: f["places"] for f in scan["findings"]}
    for key in sorted(pairs):
        if key not in current:
            raise ScanError("this scan has findings that are not in DefectDojo yet: run send first")
        target, copies = current[key], pairs[key]
        dates = [f["date"] for f in copies if f.get("date")]
        if dates and target.get("date") and min(dates) < target["date"]:
            plan["date"].append((target["id"], min(dates)))

        marked = [f for f in copies if _decided(f)]
        still_open = [f["id"] for f in copies if f["active"] and not _decided(f)]
        reason = None
        if any(f.get("risk_accepted") for f in marked):
            reason = "risk accepted"
        elif all(any(f.get(mark) for f in marked) for mark in MARKS):
            reason = "different marks"
        elif marked and still_open and not marked_wins:
            reason = "some copies marked, some open"
        elif marked and not _decided(target) and len(places[key]) > 1:
            reason = "the new finding has several places"
        if reason:
            plan["decide"].append((reason, sorted([f["id"] for f in marked] + still_open)))
            continue
        if marked and not _decided(target):
            mark = next(mark for mark in MARKS if marked[0].get(mark))
            plan["mark"].append((target["id"], mark, marked[0]["id"]))
        plan["close"].extend((number, target["id"]) for number in still_open)
    return plan


def _named(api: Api, path: str, name: str, **params) -> int:
    for row in api.list(path, name=name, **params):
        if row["name"] == name:  # the server's filter also finds longer names
            return row["id"]
    raise ScanError("this repo or source is not in DefectDojo yet: run send first")


def migrate(api: Api, scan: dict, old_title=None, apply: bool = False, marked_wins: bool = False,
            same_commit: bool = False) -> dict:
    old_title = old_title or scan["type"]
    product = _named(api, "products/", "%s:%s" % (scan["suite"], scan["repo"]))
    engagement = _named(api, "engagements/", scan["source"], product=product)
    new_type = tool_name(scan["type"]) + " Scan (SARIF)"
    tests = api.list("tests/", engagement=engagement)
    new_tests = [t["id"] for t in tests if t["test_type_name"] == new_type and t["title"] == scan["type"]]
    if not new_tests:
        raise ScanError("this type is not in DefectDojo yet: run send first")
    old_tests = [t["id"] for t in tests
                 if t["test_type_name"] != new_type and old_title in (t["title"], t["test_type_name"])]
    if not old_tests:
        raise ScanError("no old test with this title or type: name it with --old-title")

    old = [f for test in old_tests for f in api.findings_of(test)]
    new = [f for test in new_tests for f in api.findings_of(test)]
    plan = plan_migration(scan, old, new, marked_wins, same_commit)
    if apply:
        for number, date in plan["date"]:
            api.call("PATCH", "findings/%d/" % number, json={"date": date})
        for number, mark, source in plan["mark"]:
            api.call("PATCH", "findings/%d/" % number, json={mark: True, "active": False, "verified": False})
            api.call("POST", "findings/%d/notes/" % number,
                     json={"entry": "%s carried over from finding %d" % (MARKS[mark], source)})
        for number, _ in plan["close"]:  # last: a run that stops halfway leaves the old ones open
            api.call("POST", "findings/%d/close/" % number, json={"is_mitigated": True})
    return plan


def _migrate(args) -> None:
    plan = migrate(api_from_env(), load_scan(args.scan), args.old_title, args.apply, args.marked_wins,
                   args.same_commit)
    print("decisions to copy to new findings: %5d" % len(plan["mark"]))
    print("found dates to copy:               %5d" % len(plan["date"]))
    print("old open findings to close:        %5d" % len(plan["close"]))
    print("old findings for you to decide:    %5d" % sum(len(numbers) for _, numbers in plan["decide"]))
    for number, mark, source in plan["mark"]:
        print("  old %d -> new %d: %s" % (source, number, MARKS[mark].lower()))
    for number, date in plan["date"]:
        print("  new %d: found date %s" % (number, date))
    for number, replacement in plan["close"]:
        print("  old %d -> new %d: close the old one" % (number, replacement))
    for reason, numbers in plan["decide"]:
        print("  old findings %s: %s" % (", ".join(map(str, numbers)), reason))
    if args.apply:
        print("Done. The findings for you to decide were left as they are.")
    else:
        print("Preview only. Nothing was changed. Add --apply to do it.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="compare two scans of a repo; prints only counts")
    check.add_argument("old")
    check.add_argument("new")
    check.set_defaults(run=_check)
    sender = commands.add_parser("send", help="import a scan into DefectDojo")
    sender.add_argument("scan", help="the scan file, or - for standard input")
    sender.add_argument("--keep-missing", action="store_true",
                        help="leave findings open that this scan does not report")
    sender.set_defaults(run=_send)
    mover = commands.add_parser("migrate", help="move decisions on old findings to the new ones (a preview)")
    mover.add_argument("scan", help="the scan file that was sent")
    mover.add_argument("--old-title", help="title or test type of the old test (default: the scan's type)")
    mover.add_argument("--marked-wins", action="store_true",
                       help="when some old copies are marked and others open, copy the mark")
    mover.add_argument("--same-commit", action="store_true",
                       help="the old findings come from the same commit as this scan: trust an equal line")
    mover.add_argument("--apply", action="store_true", help="make the changes")
    mover.set_defaults(run=_migrate)
    args = parser.parse_args(argv)
    try:
        args.run(args)
    except ScanError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
