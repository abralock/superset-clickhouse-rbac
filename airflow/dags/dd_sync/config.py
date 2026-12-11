from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping, Optional, Union

Verify = Union[bool, str]


def _verify(value: Optional[str]) -> Verify:
    if value is None or value.strip() == "":
        return True
    low = value.strip().lower()
    if low in ("true", "1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    return value.strip()


def _guard_ratio(value: object, source: str) -> float:
    """Deletion-guard ratio in (0, 1]. 0 (or less) would silently disable the guard."""
    if value is None or (isinstance(value, str) and value.strip() == ""):
        return 0.8
    try:
        if isinstance(value, bool):
            raise TypeError
        ratio = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError("%s must be a number in (0, 1], got %r" % (source, value))
    if math.isnan(ratio) or not 0 < ratio <= 1:
        raise ValueError("%s must be in (0, 1] (0 would disable the deletion guard), got %r"
                         % (source, value))
    return ratio


@dataclass
class Settings:
    dd_api_url: str
    dd_token: Optional[str]
    dd_user: Optional[str]
    dd_password: Optional[str]
    dd_public_url: str
    ch_url: str
    ch_user: str
    ch_password: str
    dd_verify: Verify = True
    ch_verify: Verify = True
    page_size: int = 500
    overlap_minutes: int = 30
    guard_ratio: float = 0.8

    def __post_init__(self) -> None:
        self.guard_ratio = _guard_ratio(self.guard_ratio, "guard_ratio")

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings":
        api_url = env["DD_API_URL"]
        token = env.get("DD_API_TOKEN") or None
        user = env.get("DD_SYNC_USER") or None
        password = env.get("DD_SYNC_PASSWORD") or None
        if not token and not (user and password):
            raise ValueError("set DD_API_TOKEN, or both DD_SYNC_USER and DD_SYNC_PASSWORD")
        ch_url = env.get("CLICKHOUSE_SYNC_URL") or "http://{}:{}".format(
            env.get("CLICKHOUSE_HOST", "clickhouse"), env.get("CLICKHOUSE_PORT", "8123"))
        return cls(
            dd_api_url=api_url,
            dd_token=token,
            dd_user=user,
            dd_password=password,
            dd_public_url=env.get("DD_PUBLIC_URL") or api_url,
            ch_url=ch_url,
            ch_user=env["CLICKHOUSE_SYNC_USER"],
            ch_password=env["CLICKHOUSE_SYNC_PASSWORD"],
            dd_verify=_verify(env.get("DD_VERIFY")),
            ch_verify=_verify(env.get("CLICKHOUSE_VERIFY")),
            guard_ratio=_guard_ratio(env.get("DD_SYNC_GUARD_RATIO"), "DD_SYNC_GUARD_RATIO"),
        )


def _conn_url(host: Optional[str], schema: Optional[str], port: Optional[int]) -> str:
    """Airflow connection fields -> base URL. Scheme comes from host, else schema, else https."""
    host = (host or "").strip()
    if not host:
        raise ValueError("connection has no host")
    if "://" not in host:
        host = "%s://%s" % ((schema or "").strip() or "https", host)
    if port:
        scheme, rest = host.split("://", 1)
        if ":" not in rest.split("/", 1)[0]:
            head, sep, tail = rest.partition("/")
            host = "%s://%s:%d%s%s" % (scheme, head, int(port), sep, tail)
    return host.rstrip("/")


def _extra_verify(extra: Optional[Mapping[str, object]]) -> Verify:
    v = (extra or {}).get("verify", True)
    if isinstance(v, str):
        return _verify(v)
    return v if isinstance(v, bool) else True


def settings_from_conn_values(
    dd_host: Optional[str], dd_schema: Optional[str], dd_port: Optional[int],
    dd_login: Optional[str], dd_password: Optional[str], dd_extra: Optional[Mapping[str, object]],
    ch_host: Optional[str], ch_schema: Optional[str], ch_port: Optional[int],
    ch_login: Optional[str], ch_password: Optional[str], ch_extra: Optional[Mapping[str, object]],
    public_url: Optional[str] = None,
) -> Settings:
    """Pure mapping of Airflow connection fields to Settings (no Airflow imports)."""
    api_url = _conn_url(dd_host, dd_schema, dd_port)
    if dd_login:
        token, user, password = None, dd_login, dd_password or None
        if not password:
            raise ValueError("defectdojo_api: login set but password empty")
    else:
        token, user, password = (dd_password or None), None, None
        if not token:
            raise ValueError("defectdojo_api: empty login and password (token)")
    return Settings(
        dd_api_url=api_url, dd_token=token, dd_user=user, dd_password=password,
        dd_public_url=(public_url or "").strip() or api_url,
        ch_url=_conn_url(ch_host, ch_schema, ch_port),
        ch_user=ch_login or "", ch_password=ch_password or "",
        dd_verify=_extra_verify(dd_extra), ch_verify=_extra_verify(ch_extra),
        guard_ratio=_guard_ratio((dd_extra or {}).get("guard_ratio"),
                                 "defectdojo_api extra guard_ratio"),
    )
