"""Incremental and full DefectDojo -> ClickHouse sync (no Airflow imports)."""
from __future__ import annotations

import dataclasses
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Optional, Protocol, Set, Tuple

from .config import Settings
from .defectdojo import DefectDojoClient
from .transform import parse_ts, to_row, tombstone_row

log = logging.getLogger("dd_sync")


class Store(Protocol):
    def suite_divisions(self) -> Dict[str, List[str]]: ...
    def max_last_status_update(self) -> Optional[datetime]: ...
    def live_count(self) -> int: ...
    def live_product_state(self) -> Dict[int, Set[Tuple[str, str]]]: ...
    def live_ids_synced_before(self, t0: datetime) -> Set[int]: ...
    def product_ids_of(self, ids: Set[int]) -> Dict[int, int]: ...
    def write(self, rows: List[dict]) -> None: ...


def resolve_divisions(suite_divisions: Dict[str, List[str]]
                      ) -> Tuple[Dict[str, str], Dict[str, List[str]]]:
    """product_suite -> its distinct divisions  =>  (division map, ambiguous suites).

    A suite with more than one distinct division (two security.product_suites rows that
    disagree) maps to '' — fail closed: only Admin/Sec_Leadership see its findings. Picking
    either row would put findings in a division at random."""
    mapping: Dict[str, str] = {}
    ambiguous: Dict[str, List[str]] = {}
    for suite, divisions in suite_divisions.items():
        distinct = sorted(set(divisions))
        if len(distinct) == 1:
            mapping[suite] = distinct[0]
        else:
            mapping[suite] = ""
            ambiguous[suite] = distinct
    return mapping, ambiguous


def load_division_map(store: Store) -> Dict[str, str]:
    """The run's division map; logs one ERROR per ambiguous suite. Called once per run."""
    mapping, ambiguous = resolve_divisions(store.suite_divisions())
    for suite, divisions in sorted(ambiguous.items()):
        log.error("product suite %r maps to more than one division %s in "
                  "security.product_suites; its findings get division '' (Admin/"
                  "Sec_Leadership only) until one row is removed", suite, divisions)
    return mapping


class GuardError(RuntimeError):
    """The full sync saw too few findings to trust it for deletions."""


@dataclass
class SyncResult:
    mode: str
    fetched: int = 0            # findings returned by DefectDojo (all pages, incl. re-syncs)
    written: int = 0            # finding rows written (excl. tombstones)
    tombstoned: int = 0
    unmapped: Dict[str, int] = field(default_factory=dict)  # suite -> distinct findings written
    resynced_products: List[int] = field(default_factory=list)


class _Run:
    """One run: a single division map and a single synced_at (`now`) for every row."""

    def __init__(self, s: Settings, store: Store, now: datetime, division_map: Dict[str, str]):
        self.s = s
        self.store = store
        self.now = now
        self.division_map = division_map
        self.fetched = 0
        self.written = 0
        self.written_ids: Set[int] = set()
        self._unmapped: Dict[str, Set[int]] = {}

    def write(self, findings: Iterable[dict]) -> None:
        rows = [to_row(f, self.division_map, self.s.dd_public_url, self.now) for f in findings]
        for r in rows:
            self.written_ids.add(r["finding_id"])
            if r["division"] == "":
                self._unmapped.setdefault(r["product_suite"], set()).add(r["finding_id"])
        self.store.write(rows)
        self.written += len(rows)

    def report_unmapped(self) -> Dict[str, int]:
        unmapped = {suite: len(ids) for suite, ids in sorted(self._unmapped.items())}
        if unmapped:
            log.warning("unmapped product suites: %s", unmapped)
        return unmapped


def run_full(s: Settings, dd: DefectDojoClient, store: Store, now: datetime) -> SyncResult:
    return _full(s, dd, store, now, load_division_map(store))


def _full(s: Settings, dd: DefectDojoClient, store: Store, now: datetime,
          division_map: Dict[str, str]) -> SyncResult:
    t0 = now
    live_at_start = store.live_count()
    run = _Run(s, store, now, division_map)
    seen_all: Set[int] = set()
    seen_non_dup: Set[int] = set()
    for page in dd.iter_finding_pages("id"):
        run.fetched += len(page)
        run.write(page)
        for f in page:
            seen_all.add(int(f["id"]))
            if not f.get("duplicate"):
                seen_non_dup.add(int(f["id"]))
    unmapped = run.report_unmapped()

    # Only reached when every page succeeded (an HTTP error propagates above).
    if live_at_start > 0 and len(seen_non_dup) < s.guard_ratio * live_at_start:
        raise GuardError(
            "full sync saw %d non-duplicate findings but %d are live in ClickHouse "
            "(guard ratio %s); no tombstones written"
            % (len(seen_non_dup), live_at_start, s.guard_ratio))
    # Offset paging can skip a row when another is deleted mid-run, so every candidate is
    # confirmed missing first. Any error other than 404 aborts before a tombstone is written.
    candidates = sorted(store.live_ids_synced_before(t0) - seen_all)
    gone = [fid for fid in candidates if not dd.finding_exists(fid)]
    if len(gone) < len(candidates):
        log.warning("%d findings missed by paging still exist in DefectDojo; not tombstoned",
                    len(candidates) - len(gone))
    # DefectDojo answers 404 for a finding the caller cannot see. When the sync user sees
    # everything (a global role on 2.x, staff on 3.x, or a superuser), a 404 is a deletion
    # (deleted Products included).
    # Otherwise a 404 only means "deleted" when the finding's product is visible to the
    # sync user; the rest (incl. deleted Products) stay until the access is fixed (same
    # division, so no leak).
    if gone and not dd.sees_everything():
        log.warning("the DefectDojo sync user does not see every product; findings in products "
                    "it cannot see are never tombstoned \u2014 give it global Reader "
                    "(DefectDojo 2.x) or staff status (3.x)")
        visible = set(dd.products())
        product_of = store.product_ids_of(set(gone))
        hidden = [fid for fid in gone if product_of.get(fid) not in visible]
        if hidden:
            log.warning("%d findings in products not visible to the sync user were not "
                        "tombstoned \u2014 check the sync user has global Reader (DefectDojo 2.x) "
                        "or staff status (3.x)", len(hidden))
            gone = [fid for fid in gone if product_of.get(fid) in visible]
    store.write([tombstone_row(fid, now) for fid in gone])
    return SyncResult("full", run.fetched, run.written, len(gone), unmapped, [])


def run_incremental(s: Settings, dd: DefectDojoClient, store: Store,
                    now: datetime) -> SyncResult:
    division_map = load_division_map(store)
    newest = store.max_last_status_update()
    if newest is None:
        return dataclasses.replace(_full(s, dd, store, now, division_map),
                                   mode="incremental->full")

    run = _Run(s, store, now, division_map)
    # A future-dated timestamp must not pin the watermark.
    since = min(newest, now) - timedelta(minutes=s.overlap_minutes)
    # Written only after paging succeeded: a partial write would raise the watermark past
    # findings on pages that were never fetched.
    changed: List[dict] = []
    for page in dd.iter_finding_pages("-last_status_update,id"):
        run.fetched += len(page)
        stop = False
        for f in page:
            ts = parse_ts(f.get("last_status_update"))
            if ts is not None and ts < since:
                stop = True
            else:
                changed.append(f)
        if stop:
            break
    run.write(changed)

    # Product moves and suite->division mapping changes do not touch last_status_update.
    resynced: List[int] = []
    state = store.live_product_state()
    if state:
        products = dd.products()
        ptypes = dd.product_types()
        for pid in sorted(state):
            if pid not in products:
                continue  # gone from DefectDojo: the full sync tombstones its findings
            suite = ptypes[products[pid][1]]
            if state[pid] != {(suite, division_map.get(suite, ""))}:
                returned = 0
                for page in dd.iter_finding_pages("id", product_id=pid):
                    run.fetched += len(page)
                    returned += len(page)
                    # Already written this run from fresh data: avoid same-synced_at ties.
                    run.write([f for f in page if int(f["id"]) not in run.written_ids])
                if returned == 0:
                    log.warning("product %d re-sync returned no findings; its stored rows "
                                "keep their old suite/division until the full sync", pid)
                resynced.append(pid)

    return SyncResult("incremental", run.fetched, run.written, 0, run.report_unmapped(), resynced)
