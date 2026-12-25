"""DefectDojo + sync helpers for the end-to-end tests (a real DefectDojo, 2.40 or 3.x).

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


def is_v3(dd: Dd) -> bool:
    """True on DefectDojo 3.x, which has no roles: `roles/` answers 404."""
    return dd.call("GET", "roles/", ok=(404,)).status_code == 404


# What "sees every Product" means: a global Reader role on 2.40, `is_staff` on 3.x. Product Type
# access: a Reader membership on 2.40, `authorized_users` on 3.x. Every helper is idempotent and
# touches only the one user (and, on 3.x, keeps the other members of a Product Type).

def has_everything(dd: Dd, uid: int) -> bool:
    if is_v3(dd):
        return dd.get_json("users/%d/" % uid)["is_staff"] is True
    # Filtered client-side too: a server that ignored `user=` must not make us touch others.
    return any(g["user"] == uid for g in dd.list("global_roles/", user=uid))


def grant_everything(dd: Dd, uid: int) -> None:
    if has_everything(dd, uid):
        return
    if is_v3(dd):
        dd.patch("users/%d/" % uid, {"is_staff": True})
    else:
        roles = {r["name"]: r["id"] for r in dd.list("roles/")}
        dd.post_json("global_roles/", {"user": uid, "role": roles["Reader"]})


def revoke_everything(dd: Dd, uid: int) -> None:
    if is_v3(dd):
        dd.patch("users/%d/" % uid, {"is_staff": False})
        return
    for g in dd.list("global_roles/", user=uid):
        if g["user"] == uid:
            dd.call("DELETE", "global_roles/%d/" % g["id"], ok=(404,))


def grant_product_type(dd: Dd, uid: int, pt_id: int) -> None:
    if is_v3(dd):
        members = dd.get_json("product_types/%d/" % pt_id)["authorized_users"]
        if uid not in members:  # PATCH replaces the list
            dd.patch("product_types/%d/" % pt_id, {"authorized_users": sorted(set(members) | {uid})})
        return
    roles = {r["name"]: r["id"] for r in dd.list("roles/")}
    if not [m for m in dd.list("product_type_members/", user=uid, product_type=pt_id)
            if m["user"] == uid and m["product_type"] == pt_id]:
        dd.post_json("product_type_members/",
                     {"user": uid, "product_type": pt_id, "role": roles["Reader"]})


def revoke_product_type(dd: Dd, uid: int, pt_id: int) -> None:
    if is_v3(dd):
        members = dd.get_json("product_types/%d/" % pt_id)["authorized_users"]
        if uid in members:
            dd.patch("product_types/%d/" % pt_id,
                     {"authorized_users": sorted(set(members) - {uid})})
        return
    for m in dd.list("product_type_members/", user=uid, product_type=pt_id):
        if m["user"] == uid and m["product_type"] == pt_id:
            dd.call("DELETE", "product_type_members/%d/" % m["id"], ok=(404,))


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
