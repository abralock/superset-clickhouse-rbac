"""Keep an issue reported by an AI scan the same DefectDojo finding when lines or wording change.

Your scan script writes one JSON file per repo and type and calls this file instead of creating
findings itself. The ID of a finding is made here, from the type, the file and the variable name
(or the HTTP method and route), never from the line, the AI's wording or a secret value.

  python ai_findings.py check OLD.json NEW.json    compare two scans of a repo; prints only counts

Guide: docs/AI_FINDINGS.md. Works with DefectDojo 2.40 and 3.6, on Python 3.8+.
Messages never show a name, title, route, file path, token or server answer: a finding is named by
its position in the scan file (1 = first) or by its DefectDojo number.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]  # most severe first
MAX_ID = 500  # length of DefectDojo's unique_id_from_tool
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,99}")
TOKEN_PREFIXES = ("AKIA", "ASIA", "ghp_", "gho_", "ghs_", "github_pat_", "glpat-", "sk-", "xox", "eyJ")
ROUTE_PARAMETER = re.compile(r"\{[^{}/]*\}|<[^<>/]*>|(?<=/):[^/]+")


class ScanError(Exception):
    """An expected problem; the message is safe to print."""


# ---------------------------------------------------------------- IDs

def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _text(value) -> str:
    return "" if value is None else str(value).strip()


def _path(item: dict, position: int) -> str:
    path = _text(item.get("file")).replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    if not path or path.startswith("/") or re.match(r"[A-Za-z]:", path) or ".." in path.split("/"):
        raise ScanError("finding %d: 'file' must be a path from the root of the repo" % position)
    return path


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


def finding_id(type_name: str, item: dict, position: int) -> str:
    slug, path, label = _slug(type_name), _path(item, position), _label(item, position)
    if _text(item.get("route")):
        parts = [slug, _text(item.get("method")).upper() or "ANY", label]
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
                 "label": _label(item, position)}
        groups.setdefault(finding_id(scan["type"], item, position), []).append(found)

    scan["findings"] = []
    for key in sorted(groups):
        same = sorted(groups[key], key=lambda f: _place_order(f["place"]))
        first = same[0]
        scan["findings"].append({
            "id": key, "label": first["label"], "file": first["place"][0], "line": first["place"][1],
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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="compare two scans of a repo; prints only counts")
    check.add_argument("old")
    check.add_argument("new")
    check.set_defaults(run=_check)
    args = parser.parse_args(argv)
    try:
        args.run(args)
    except ScanError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
