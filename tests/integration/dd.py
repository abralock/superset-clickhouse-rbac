"""DefectDojo + sync helpers for the end-to-end tests (real DefectDojo 2.40.3).

The DefectDojo URL always comes from the environment (DD_API_URL); never hard-code it.
"""
from __future__ import annotations

import dataclasses
import os
from datetime import datetime, timezone

import requests

from dd_sync.clickhouse import ClickHouseClient, FindingStore
from dd_sync.config import Settings
from dd_sync.defectdojo import DefectDojoClient
from dd_sync.http import make_session
from dd_sync.sync import SyncResult, run_full, run_incremental

API = os.environ["DD_API_URL"].rstrip("/") + "/api/v2/"
TIMEOUT = 120


class Dd(requests.Session):
    """requests.Session bound to the DefectDojo API; paths are relative to /api/v2/.

    Every call raises on HTTP >= 400 unless `ok` lists the status code."""

    def call(self, method: str, path: str, ok=(), **kw) -> requests.Response:
        r = self.request(method, API + path.lstrip("/"), timeout=TIMEOUT, **kw)
        if r.status_code >= 400 and r.status_code not in ok:
            raise AssertionError("%s %s: HTTP %d %s"
                                 % (method, path, r.status_code, r.text[:500]))
        return r

    def get_json(self, path: str, **params) -> dict:
        return self.call("GET", path, params=params).json()

    def list(self, path: str, **params) -> list:
        out, offset = [], 0
        while True:
            body = self.get_json(path, limit=500, offset=offset, **params)
            out.extend(body["results"])
            if not body.get("next") or not body["results"]:
                return out
            offset += len(body["results"])

    def patch(self, path: str, data: dict) -> dict:  # type: ignore[override]
        return self.call("PATCH", path, json=data).json()

    def post_json(self, path: str, data: dict) -> dict:
        return self.call("POST", path, json=data).json()


def dd_login(username: str, password: str) -> Dd:
    s = Dd()
    r = s.post(API + "api-token-auth/", json={"username": username, "password": password},
               timeout=TIMEOUT)
    r.raise_for_status()
    s.headers["Authorization"] = "Token " + r.json()["token"]
    return s


def dd_admin() -> Dd:
    return dd_login(os.environ["DD_ADMIN_USER"], os.environ["DD_ADMIN_PASSWORD"])


def settings() -> Settings:
    return Settings.from_env(os.environ)


def store(s: Settings = None) -> FindingStore:
    s = s or settings()
    return FindingStore(ClickHouseClient(s.ch_url, s.ch_user, s.ch_password,
                                         make_session(s.ch_verify)))


def run_sync(mode: str, overlap_minutes: int = None) -> SyncResult:
    """Build the clients exactly as `python -m dd_sync` does, then run one sync.

    `overlap_minutes=0` forces the incremental product/mapping re-sync path even when every
    finding is younger than the 30-minute overlap (e.g. right after `make defectdojo-seed`),
    where the overlap alone would re-fetch, and so already fix, every finding."""
    s = settings()
    if overlap_minutes is not None:
        s = dataclasses.replace(s, overlap_minutes=overlap_minutes)
    dd = DefectDojoClient.from_settings(s)
    run = {"incremental": run_incremental, "full": run_full}[mode]
    return run(s, dd, store(s), datetime.now(timezone.utc))
