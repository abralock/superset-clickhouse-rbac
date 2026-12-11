from __future__ import annotations

from typing import Dict, Iterator, List, Optional, Tuple

import requests

from .config import Settings
from .http import make_session

TIMEOUT = 120


class DefectDojoClient:
    def __init__(self, base_url: str, token: str, session: requests.Session,
                 page_size: int = 500):
        self.base_url = base_url.rstrip("/")
        self.session = session
        self.page_size = page_size
        self.session.headers["Authorization"] = "Token " + token

    @classmethod
    def from_settings(cls, s: Settings) -> "DefectDojoClient":
        session = make_session(s.dd_verify)
        base = s.dd_api_url.rstrip("/")
        token = s.dd_token
        if not token:
            resp = session.post(
                base + "/api/v2/api-token-auth/",
                json={"username": s.dd_user, "password": s.dd_password},
                timeout=TIMEOUT,
            )
            resp.raise_for_status()
            token = resp.json()["token"]
        return cls(base, token, session, s.page_size)

    def _pages(self, path: str, params: Dict[str, object]) -> Iterator[List[dict]]:
        # Offsets are built from our own base_url; the response's `next` is only a stop signal
        # (behind a TLS proxy DefectDojo may emit it with the wrong scheme/host).
        offset = 0
        while True:
            q = dict(params, limit=self.page_size, offset=offset)
            resp = self.session.get(self.base_url + path, params=q, timeout=TIMEOUT)
            resp.raise_for_status()
            body = resp.json()
            results = body["results"]
            if results:
                yield results
            if not body.get("next") or not results:
                return
            offset += len(results)

    def iter_finding_pages(self, ordering: str,
                           product_id: Optional[int] = None) -> Iterator[List[dict]]:
        params: Dict[str, object] = {"o": ordering, "related_fields": "true"}
        if product_id is not None:
            params["test__engagement__product"] = product_id
        return self._pages("/api/v2/findings/", params)

    def finding_exists(self, finding_id: int) -> bool:
        """True on 200, False on 404; anything else raises (callers must not guess)."""
        resp = self.session.get("%s/api/v2/findings/%d/" % (self.base_url, int(finding_id)),
                                timeout=TIMEOUT)
        if resp.status_code == 404:
            return False
        resp.raise_for_status()
        if resp.status_code != 200:
            raise requests.HTTPError("unexpected HTTP %d for finding %d"
                                     % (resp.status_code, finding_id), response=resp)
        return True

    def has_global_role(self) -> bool:
        """True when the token's user sees every Product: a global role, or a superuser.

        GET /api/v2/user_profile/: `global_role` is null/absent without one, else an object
        with a `role`; `user.is_superuser` is true for superusers (who see everything without
        a global role). Errors raise: callers must not guess about visibility."""
        resp = self.session.get(self.base_url + "/api/v2/user_profile/", timeout=TIMEOUT)
        resp.raise_for_status()
        body = resp.json()
        user = body.get("user")
        if isinstance(user, dict) and user.get("is_superuser") is True:
            return True
        global_role = body.get("global_role")
        return isinstance(global_role, dict) and global_role.get("role") is not None

    def products(self) -> Dict[int, Tuple[str, int]]:
        return {p["id"]: (p["name"], p["prod_type"])
                for page in self._pages("/api/v2/products/", {}) for p in page}

    def product_types(self) -> Dict[int, str]:
        return {t["id"]: t["name"]
                for page in self._pages("/api/v2/product_types/", {}) for t in page}
