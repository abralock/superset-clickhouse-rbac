from __future__ import annotations

from typing import Tuple

from .clickhouse import ClickHouseClient, FindingStore
from .config import Settings
from .defectdojo import DefectDojoClient
from .http import make_session


def build_clients(s: Settings) -> Tuple[DefectDojoClient, FindingStore]:
    dd = DefectDojoClient.from_settings(s)
    store = FindingStore(ClickHouseClient(s.ch_url, s.ch_user, s.ch_password, make_session(s.ch_verify)))
    return dd, store
