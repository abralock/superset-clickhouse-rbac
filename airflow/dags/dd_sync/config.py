from __future__ import annotations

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
            guard_ratio=float(env.get("DD_SYNC_GUARD_RATIO") or 0.8),
        )
