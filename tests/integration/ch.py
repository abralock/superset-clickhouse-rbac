"""Tiny ClickHouse HTTP helper for integration tests (stdlib + requests)."""
from __future__ import annotations

import json
import os

import requests

URL = os.environ.get("CLICKHOUSE_URL", "http://clickhouse:8123")
ADMIN = (os.environ["CLICKHOUSE_USER"], os.environ["CLICKHOUSE_PASSWORD"])
SYNC = (os.environ["CLICKHOUSE_SYNC_USER"], os.environ["CLICKHOUSE_SYNC_PASSWORD"])
RO = (os.environ["CLICKHOUSE_SUPERSET_USER"], os.environ["CLICKHOUSE_SUPERSET_PASSWORD"])


class ChError(Exception):
    pass


def _post(sql, auth, data=None):
    params = {"query": sql} if data is not None else None
    body = data if data is not None else sql.encode()
    r = requests.post(URL, params=params, data=body, auth=auth, timeout=60)
    if r.status_code != 200:
        raise ChError(r.text)
    return r.text


def ch_query(sql: str, user=ADMIN) -> list:
    """Run a query, return rows as dicts. `user` is a (name, password) tuple."""
    out = _post(sql.rstrip().rstrip(";") + " FORMAT JSONEachRow", user)
    return [json.loads(line) for line in out.splitlines() if line]


def ch_insert(table: str, rows: list, user=SYNC) -> None:
    """INSERT rows (list of dicts) as dd_sync by default."""
    if not rows:
        return
    data = "\n".join(json.dumps(r) for r in rows).encode()
    _post("INSERT INTO %s FORMAT JSONEachRow" % table, user, data)
