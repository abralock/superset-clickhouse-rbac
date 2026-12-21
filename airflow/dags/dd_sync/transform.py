from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, Optional


def parse_ts(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp (Z, offset, microseconds) to aware UTC."""
    if not value:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _fmt(dt: Optional[datetime]) -> Optional[str]:
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else None


def _fmt_ms(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S") + ".%03d" % (dt.microsecond // 1000)


def derive_status(f: dict) -> str:
    if f.get("false_p"):
        return "false_positive"
    if f.get("out_of_scope"):
        return "out_of_scope"
    if f.get("risk_accepted"):
        return "risk_accepted"
    if f.get("is_mitigated"):
        return "mitigated"
    if f.get("active"):
        return "open"
    return "inactive"


# Engagement (repo) name prefix -> source system. Repos are named `<prefix>:<repo>`
# (`gitlab:billing-api`, `azure:billing-api`), so the same repo name in two source systems
# stays two repos. Only these prefixes count; to add a system, add a line here.
SOURCE_PREFIXES = {"gitlab": "gitlab", "azure": "azure-devops", "azure-devops": "azure-devops"}
SCM_TAG_PREFIX = "scm:"


def name_source(name) -> str:
    """Source system from the Engagement name's prefix (`gitlab:x` -> 'gitlab'), else ''.

    Case and spaces around the prefix are ignored. A name without a colon, or with a prefix
    not in SOURCE_PREFIXES (a typo, `https://...`), gives ''.
    """
    head, sep, _ = str(name or "").partition(":")
    return SOURCE_PREFIXES.get(head.strip().lower(), "") if sep else ""


def scm_source(tags) -> str:
    """Fallback for repos without a name prefix: the finding's `scm:<name>` tag(s).

    Lower-cased; no tag gives ''; several different scm tags are all kept, sorted and
    comma-joined, so a conflict stays visible.
    """
    names = set()
    for tag in tags or ():
        text = str(tag).strip().lower()
        if text.startswith(SCM_TAG_PREFIX) and text[len(SCM_TAG_PREFIX):].strip():
            names.add(text[len(SCM_TAG_PREFIX):].strip())
    return ",".join(sorted(names))


def repo_source(engagement_name, tags) -> str:
    """The `source` column: the Engagement name prefix wins; the scm tag is the fallback."""
    return name_source(engagement_name) or scm_source(tags)


def to_row(f: dict, division_map: Dict[str, str], public_url: str, synced_at: datetime) -> dict:
    test = f["related_fields"]["test"]
    engagement = test["engagement"]
    product = engagement["product"]
    suite = product["prod_type"]["name"]
    found = parse_ts(f["date"][:10] + "T00:00:00Z")  # date only, midnight UTC
    fid = int(f["id"])
    return {
        "finding_id": fid,
        "division": division_map.get(suite, ""),
        "product_suite": suite,
        "product_id": int(product["id"]),
        "product": product["name"],
        "repo": engagement["name"],
        "source": repo_source(engagement["name"], f.get("tags")),
        "defect_type": test["test_type"]["name"],
        "title": f.get("title") or "",
        "severity": (f.get("severity") or "").lower(),
        "status": derive_status(f),
        "active": int(bool(f.get("active"))),
        "verified": int(bool(f.get("verified"))),
        "false_p": int(bool(f.get("false_p"))),
        "is_mitigated": int(bool(f.get("is_mitigated"))),
        "risk_accepted": int(bool(f.get("risk_accepted"))),
        "out_of_scope": int(bool(f.get("out_of_scope"))),
        "cwe": int(f.get("cwe") or 0),
        "vulnerability_ids": [v["vulnerability_id"] for v in (f.get("vulnerability_ids") or [])],
        "component_name": f.get("component_name") or "",
        "component_version": f.get("component_version") or "",
        "file_path": f.get("file_path") or "",
        "line": int(f.get("line") or 0),
        "found_at": _fmt(found),
        "created_at": _fmt(parse_ts(f.get("created"))),
        "last_status_update": _fmt(parse_ts(f.get("last_status_update"))),
        "mitigated_at": _fmt(parse_ts(f.get("mitigated"))),
        "finding_url": "%s/finding/%d" % (public_url.rstrip("/"), fid),
        "synced_at": _fmt_ms(synced_at),
        "is_deleted": 1 if f.get("duplicate") else 0,
    }


def tombstone_row(finding_id: int, synced_at: datetime) -> dict:
    return {"finding_id": int(finding_id), "synced_at": _fmt_ms(synced_at), "is_deleted": 1}
