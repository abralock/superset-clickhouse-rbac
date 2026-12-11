"""In-memory stand-in for dd_sync.clickhouse.FindingStore.

Keeps every written row (like the ReplacingMergeTree before merges) and computes the
same argMax(..., synced_at) semantics in Python. On a synced_at tie the later write wins.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple


def _parse(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in value else "%Y-%m-%d %H:%M:%S"
    return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)


class FakeStore:
    def __init__(self, division_map: Dict[str, str]):
        self.division_map_data = dict(division_map)
        self.rows: List[dict] = []

    # --- Store protocol -------------------------------------------------------------
    def division_map(self) -> Dict[str, str]:
        return dict(self.division_map_data)

    def max_last_status_update(self) -> Optional[datetime]:
        values = [_parse(r.get("last_status_update")) for r in self.rows]
        values = [v for v in values if v is not None]
        return max(values) if values else None

    def live_count(self) -> int:
        return len(self.view_rows())

    def live_product_state(self) -> Dict[int, Set[Tuple[str, str]]]:
        state: Dict[int, Set[Tuple[str, str]]] = {}
        for r in self.view_rows().values():
            state.setdefault(r["product_id"], set()).add((r["product_suite"], r["division"]))
        return state

    def live_ids_synced_before(self, t0: datetime) -> Set[int]:
        if t0.tzinfo is None:
            raise ValueError("t0 must be timezone-aware")
        t0 = t0.astimezone(timezone.utc)
        t0 = t0.replace(microsecond=t0.microsecond // 1000 * 1000)  # DateTime64(3)
        return {fid for fid, r in self.view_rows().items() if _parse(r["synced_at"]) < t0}

    def product_ids_of(self, ids: Set[int]) -> Dict[int, int]:
        return {fid: r["product_id"] for fid, r in self._latest().items() if fid in ids}

    def write(self, rows: List[dict]) -> None:
        self.rows.extend(dict(r) for r in rows)

    # --- test helpers ---------------------------------------------------------------
    def _latest(self) -> Dict[int, dict]:
        latest: Dict[int, dict] = {}
        for r in self.rows:
            cur = latest.get(r["finding_id"])
            if cur is None or _parse(r["synced_at"]) >= _parse(cur["synced_at"]):
                latest[r["finding_id"]] = r
        return latest

    def view_rows(self) -> Dict[int, dict]:
        """What security.repo_scan_results shows: latest version per finding, if live."""
        return {fid: r for fid, r in self._latest().items() if r["is_deleted"] == 0}
