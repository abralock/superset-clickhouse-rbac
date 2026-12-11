from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

# Latest version of every finding, read from the base table (dd_sync cannot read
# the view). Never FINAL: correctness must not depend on background merges.
_LATEST = (
    "SELECT finding_id, "
    "argMax(is_deleted, synced_at) AS is_deleted, "
    "argMax(product_id, synced_at) AS product_id, "
    "argMax(product_suite, synced_at) AS product_suite, "
    "argMax(division, synced_at) AS division, "
    "max(synced_at) AS last_synced "
    "FROM security.defectdojo_findings GROUP BY finding_id"
)


# Ids per product_ids_of query: parameters travel in the URL (ClickHouse http_max_uri_size
# defaults to 1 MiB); 5000 ids of up to 20 digits stay far below it.
_ID_CHUNK = 5000


class ClickHouseError(Exception):
    pass


class ClickHouseClient:
    """Minimal ClickHouse HTTP client (JSONEachRow in and out)."""

    def __init__(self, url: str, user: str, password: str, session, timeout: int = 60):
        self._url = url
        self._session = session
        self._timeout = timeout
        self._headers = {"X-ClickHouse-User": user, "X-ClickHouse-Key": password}

    def _post(self, query_params: dict, body: bytes) -> str:
        r = self._session.post(self._url, params=query_params, data=body,
                               headers=self._headers, timeout=self._timeout)
        if r.status_code != 200:
            raise ClickHouseError("ClickHouse HTTP %d: %s" % (r.status_code, r.text.strip()))
        return r.text

    def query(self, sql: str, params: Optional[dict] = None) -> List[dict]:
        qp = {"output_format_json_quote_64bit_integers": "0"}
        for k, v in (params or {}).items():
            qp["param_" + k] = v
        text = self._post(qp, (sql.rstrip().rstrip(";") + " FORMAT JSONEachRow").encode("utf-8"))
        return [json.loads(line) for line in text.splitlines() if line]

    def insert(self, table: str, rows: List[dict]) -> None:
        if not rows:
            return
        body = "\n".join(json.dumps(r) for r in rows).encode("utf-8")
        self._post({"query": "INSERT INTO %s FORMAT JSONEachRow" % table}, body)


def _ts(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    if value.startswith("1970-01-01 00:00:00"):  # epoch zero == "no value"
        return None
    fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in value else "%Y-%m-%d %H:%M:%S"
    return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)


class FindingStore:
    def __init__(self, ch: ClickHouseClient):
        self._ch = ch

    def suite_divisions(self) -> Dict[str, List[str]]:
        """product_suite -> its distinct divisions (more than one = ambiguous mapping)."""
        rows = self._ch.query(
            "SELECT product_suite, groupUniqArray(division) AS divisions "
            "FROM security.product_suites GROUP BY product_suite")
        return {r["product_suite"]: sorted(r["divisions"]) for r in rows}

    def max_last_status_update(self) -> Optional[datetime]:
        rows = self._ch.query(
            "SELECT max(last_status_update) AS m FROM security.defectdojo_findings")
        m = rows[0]["m"] if rows else None
        return _ts(m)

    def live_count(self) -> int:
        rows = self._ch.query("SELECT count() AS c FROM (%s) WHERE is_deleted = 0" % _LATEST)
        return int(rows[0]["c"])

    def live_product_state(self) -> Dict[int, Set[Tuple[str, str]]]:
        rows = self._ch.query(
            "SELECT DISTINCT product_id, product_suite, division FROM (%s) WHERE is_deleted = 0"
            % _LATEST)
        state: Dict[int, Set[Tuple[str, str]]] = {}
        for r in rows:
            state.setdefault(int(r["product_id"]), set()).add((r["product_suite"], r["division"]))
        return state

    def live_ids_synced_before(self, t0: datetime) -> Set[int]:
        if t0.tzinfo is None:
            raise ValueError("t0 must be timezone-aware")
        t0 = t0.astimezone(timezone.utc)
        value = t0.strftime("%Y-%m-%d %H:%M:%S") + ".%03d" % (t0.microsecond // 1000)
        rows = self._ch.query(
            "SELECT finding_id FROM (%s) WHERE is_deleted = 0 "
            "AND last_synced < {t0:DateTime64(3, 'UTC')}" % _LATEST,
            {"t0": value})
        return {int(r["finding_id"]) for r in rows}

    def product_ids_of(self, ids: Set[int]) -> Dict[int, int]:
        """finding_id -> product_id of its latest version, for the ids that are stored."""
        out: Dict[int, int] = {}
        todo = sorted(int(i) for i in ids)
        for start in range(0, len(todo), _ID_CHUNK):  # keeps the URL (params) bounded
            chunk = todo[start:start + _ID_CHUNK]
            rows = self._ch.query(
                "SELECT finding_id, argMax(product_id, synced_at) AS product_id "
                "FROM security.defectdojo_findings "
                "WHERE finding_id IN (SELECT arrayJoin({ids:Array(UInt64)})) "
                "GROUP BY finding_id",
                {"ids": "[%s]" % ",".join(str(i) for i in chunk)})
            out.update((int(r["finding_id"]), int(r["product_id"])) for r in rows)
        return out

    def write(self, rows: List[dict]) -> None:
        self._ch.insert("security.defectdojo_findings", rows)
