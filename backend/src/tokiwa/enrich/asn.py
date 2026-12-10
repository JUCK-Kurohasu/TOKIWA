"""ASN enricher: ``source.asn`` / ``source.asn_org`` from an operator-placed CSV file, for display only (issue #250).

What it is
----------
The operator places one or more IP-to-ASN CSV files and lists them in ``detection.asn_csv_files``. TOKIWA bundles no
ASN data and downloads none. The first supported format is the IP2Location LITE ASN CSV (IPv4 and IPv6 files; no
header; five quoted columns ``"<start int>","<end int>","<cidr>","<asn>","<as name>"``; ``-`` in the ASN column marks
an unassigned range, which is skipped). The address family is decided per row from the CIDR column, so one list can
hold the IPv4 and the IPv6 file.

What it is *not* (decision of 2026-12-10)
-----------------------------------------
Display only. The ASN is not a correlation key, never merges incidents or alerts, and is never part of a response
proposal: one ASN can hold millions of unrelated users (a cloud provider, a residential ISP), so "same ASN" says
very little about "same actor". The only consumers are the UI (``GET /api/v1/incidents/{id}/asn-groups``) and the
event itself. ``triage.evidence`` already lists ``asn_org`` in the (untrusted) event summary shown to the LLM; an AS
name is free text set by whoever registered the AS, which is one more reason for the untrusted envelope.

Like ``ip_prefix`` / ``campaign_id`` the value is server-assigned: whatever a sender put in ``asn`` / ``asn_org`` of
either endpoint is discarded first (a sensor token must not label another network's traffic), also when no file is
configured. Only the source gets a value, only from its own ``ip``.

Loading
-------
* Parsed once at start-up and re-checked about once a minute (:data:`RELOAD_CHECK_SECONDS`); a file is re-read when
  its modification time or size changes. Parsing runs in a thread (``asyncio.to_thread``); the finished table is an
  immutable snapshot swapped in with one assignment, so lookups never see a half-built table. ``enrich`` never loads:
  before the first snapshot exists the fields stay empty.
* Memory (real files have hundreds of thousands of rows): sorted ``array`` columns, never one object per row. IPv4
  bounds and ASNs are 4-byte ``array('I')`` entries; IPv6 bounds are two 8-byte halves each (about 40 bytes per IPv6
  row, 20 per IPv4 row); AS names are interned (many ranges share one name) and referenced by index. Lookup is
  ``bisect`` over the sorted range starts.
* Malformed rows (wrong column count, non-integer or out-of-range bounds, start > end, ASN outside 1..2^32-1) are
  skipped and counted; ranges that overlap an earlier (lower-start) range are skipped and counted too, because
  ``bisect`` needs disjoint ranges. Only counts are logged, never a row.
* Fail open: a missing or unreadable configured file is an ERROR in the log (at start-up and whenever a changed file
  fails again), the fields stay empty, and ``asn-groups`` answers ``available: false, reason: load_failed``. The
  server still starts: a monitoring server that refuses to boot over a display-only enrichment is worse than one
  without ASN labels. If a *reload* of a previously good table fails, the last good table is kept (stale beats blind).
  Replace a file atomically (write elsewhere, then ``mv``): a half-written file is read as whatever rows it holds.
  :func:`status` is what a health check should call (not wired into ``/health`` here: shared file, see the work log).
"""

from __future__ import annotations

import asyncio
import csv
import ipaddress
import logging
from array import array
from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from tokiwa.config import get_settings
from tokiwa.enrich.base import Enricher, register_enricher
from tokiwa.runtime import on_startup, periodic
from tokiwa.schemas.events import Event
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

RELOAD_CHECK_SECONDS = 60.0  # how often the files' (mtime, size) are compared; not a setting on purpose
MAX_NAME_CHARS = 128
_MAX_V4 = 0xFFFF_FFFF
_MAX_V6 = (1 << 128) - 1
_MASK64 = (1 << 64) - 1
_MAX_ASN = 0xFFFF_FFFF

REASON_NOT_CONFIGURED = "not_configured"
REASON_LOAD_FAILED = "load_failed"
REASON_LOADING = "loading"  # configured, the start-up load has not finished yet


@dataclass(frozen=True, slots=True)
class AsnRecord:
    asn: int
    org: str | None


# --------------------------------------------------------------------------------------------- range tables


class _V4Ranges:
    """Disjoint IPv4 ranges sorted by start: 4-byte columns, ``bisect`` over the starts."""

    __slots__ = ("asn", "end", "org", "start")

    def __init__(self) -> None:
        self.start = array("I")
        self.end = array("I")
        self.asn = array("I")
        self.org = array("I")

    def __len__(self) -> int:
        return len(self.start)

    def add(self, start: int, end: int, asn: int, org: int) -> None:
        self.start.append(start)
        self.end.append(end)
        self.asn.append(asn)
        self.org.append(org)

    def freeze(self) -> tuple[_V4Ranges, int]:
        """Sorted copy without ranges that overlap an earlier one; ``(table, overlapping rows skipped)``."""
        out = _V4Ranges()
        skipped = 0
        last_end = -1
        for i in sorted(range(len(self.start)), key=self.start.__getitem__):
            if self.start[i] <= last_end:
                skipped += 1
                continue
            out.add(self.start[i], self.end[i], self.asn[i], self.org[i])
            last_end = self.end[i]
        return out, skipped

    def find(self, x: int) -> int | None:
        i = bisect_right(self.start, x) - 1
        return i if i >= 0 and x <= self.end[i] else None


class _V6Ranges:
    """Disjoint IPv6 ranges: 128-bit bounds as two unsigned 64-bit halves (no big ``int`` object per row)."""

    __slots__ = ("asn", "end_hi", "end_lo", "org", "start_hi", "start_lo")

    def __init__(self) -> None:
        self.start_hi = array("Q")
        self.start_lo = array("Q")
        self.end_hi = array("Q")
        self.end_lo = array("Q")
        self.asn = array("I")
        self.org = array("I")

    def __len__(self) -> int:
        return len(self.start_hi)

    def add(self, start: int, end: int, asn: int, org: int) -> None:
        self.start_hi.append(start >> 64)
        self.start_lo.append(start & _MASK64)
        self.end_hi.append(end >> 64)
        self.end_lo.append(end & _MASK64)
        self.asn.append(asn)
        self.org.append(org)

    def _start(self, i: int) -> tuple[int, int]:
        return (self.start_hi[i], self.start_lo[i])

    def _end(self, i: int) -> tuple[int, int]:
        return (self.end_hi[i], self.end_lo[i])

    def freeze(self) -> tuple[_V6Ranges, int]:
        out = _V6Ranges()
        skipped = 0
        last_end: tuple[int, int] | None = None
        for i in sorted(range(len(self)), key=self._start):
            if last_end is not None and self._start(i) <= last_end:
                skipped += 1
                continue
            out.start_hi.append(self.start_hi[i])
            out.start_lo.append(self.start_lo[i])
            out.end_hi.append(self.end_hi[i])
            out.end_lo.append(self.end_lo[i])
            out.asn.append(self.asn[i])
            out.org.append(self.org[i])
            last_end = self._end(i)
        return out, skipped

    def find(self, x: int) -> int | None:
        key = (x >> 64, x & _MASK64)
        i = bisect_right(range(len(self)), key, key=self._start) - 1
        return i if i >= 0 and key <= self._end(i) else None


class _Names:
    """AS names interned: many ranges share one name. Index 0 is "no name"."""

    def __init__(self) -> None:
        self.names: list[str] = [""]
        self._index: dict[str, int] = {}

    def intern(self, name: str) -> int:
        if not name:
            return 0
        i = self._index.get(name)
        if i is None:
            i = len(self.names)
            self.names.append(name)
            self._index[name] = i
        return i


class AsnTable:
    """Immutable lookup snapshot (built once, then only read)."""

    def __init__(self, v4: _V4Ranges, v6: _V6Ranges, names: list[str]) -> None:
        self._v4 = v4
        self._v6 = v6
        self._names = names

    @property
    def ranges_v4(self) -> int:
        return len(self._v4)

    @property
    def ranges_v6(self) -> int:
        return len(self._v6)

    def __len__(self) -> int:
        return len(self._v4) + len(self._v6)

    def lookup(self, ip: str | None) -> AsnRecord | None:
        """The ASN record of ``ip``; None for a non-IP, an address in no listed range or in an unassigned one."""
        try:
            addr = ipaddress.ip_address((ip or "").strip())
        except ValueError:
            return None
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped  # same as the campaign prefix: ::ffff:203.0.113.7 is an IPv4 client
        if isinstance(addr, ipaddress.IPv4Address):
            i = self._v4.find(int(addr))
            if i is None:
                return None
            return AsnRecord(self._v4.asn[i], self._names[self._v4.org[i]] or None)
        j = self._v6.find(int(addr))
        if j is None:
            return None
        return AsnRecord(self._v6.asn[j], self._names[self._v6.org[j]] or None)


# --------------------------------------------------------------------------------------------- parsing


@dataclass(slots=True)
class _Counts:
    files_ok: int = 0
    files_failed: int = 0
    unassigned: int = 0
    malformed: int = 0
    overlapping: int = 0


def _decimal(text: str) -> int | None:
    t = text.strip()
    # no "+5", "1_0", "-3", full-width digits; at most 40 digits (2^128 has 39): int() of a huge string raises
    return int(t) if t.isascii() and t.isdecimal() and len(t) <= 40 else None


def _clean_name(text: str) -> str:
    name = "".join(ch for ch in text.strip()[: MAX_NAME_CHARS * 2] if ch.isprintable()).strip()
    return "" if name == "-" else name[:MAX_NAME_CHARS]


def _read_file(path: Path, v4: _V4Ranges, v6: _V6Ranges, names: _Names, counts: _Counts) -> None:
    """Parse one CSV into the builders. Raises ``OSError`` when the file cannot be read (the caller counts it)."""
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        while True:
            try:
                row = next(reader)
            except StopIteration:
                return
            except csv.Error:
                counts.malformed += 1
                continue
            if not row:
                continue  # blank line
            if len(row) < 5:
                counts.malformed += 1
                continue
            start, end = _decimal(row[0]), _decimal(row[1])
            cidr = row[2].strip()
            if start is None or end is None or start > end:
                counts.malformed += 1
                continue
            wide = ":" in cidr or ("." not in cidr and end > _MAX_V4)
            if end > (_MAX_V6 if wide else _MAX_V4):
                counts.malformed += 1
                continue
            asn_text = row[3].strip()
            if asn_text == "-":
                counts.unassigned += 1
                continue
            asn = _decimal(asn_text)
            if asn is None or not 1 <= asn <= _MAX_ASN:
                counts.malformed += 1
                continue
            (v6 if wide else v4).add(start, end, asn, names.intern(_clean_name(row[4])))


@dataclass(frozen=True, slots=True)
class AsnState:
    """What the loader knows right now (immutable; replaced as a whole)."""

    signature: tuple[
        tuple[str, int, int], ...
    ] = ()  # (path, mtime_ns, size) per configured file; (-1, -1) = missing
    table: AsnTable | None = None
    reason: str | None = REASON_NOT_CONFIGURED  # None = loaded
    files_ok: int = 0
    files_failed: int = 0
    unassigned: int = 0
    malformed: int = 0
    overlapping: int = 0
    stale: bool = False  # the table is from an earlier load; the latest attempt failed
    loaded_at: datetime | None = field(default=None, compare=False)

    @property
    def available(self) -> bool:
        return self.table is not None and len(self.table) > 0


def _signature(paths: Sequence[Path]) -> tuple[tuple[str, int, int], ...]:
    out = []
    for p in paths:
        try:
            st = p.stat()
            out.append((str(p), st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((str(p), -1, -1))
    return tuple(out)


def build_state(paths: Sequence[Path], signature: tuple[tuple[str, int, int], ...]) -> AsnState:
    """Blocking: parse every configured file. Never raises; per-file failures are counted and logged as ERROR."""
    v4, v6, names, counts = _V4Ranges(), _V6Ranges(), _Names(), _Counts()
    for path in paths:
        try:
            _read_file(path, v4, v6, names, counts)
            counts.files_ok += 1
        except (OSError, ValueError) as exc:  # missing, unreadable, a directory, NUL bytes ...
            counts.files_failed += 1
            log.error(
                "asn: cannot read configured file %s (%s); its ASN data is unavailable (detection.asn_csv_files)",
                path,
                type(exc).__name__,
            )
    f4, skipped4 = v4.freeze()
    f6, skipped6 = v6.freeze()
    counts.overlapping = skipped4 + skipped6
    table = AsnTable(f4, f6, names.names)
    return AsnState(
        signature=signature,
        table=table,
        reason=REASON_LOAD_FAILED if counts.files_failed or len(table) == 0 else None,
        files_ok=counts.files_ok,
        files_failed=counts.files_failed,
        unassigned=counts.unassigned,
        malformed=counts.malformed,
        overlapping=counts.overlapping,
        loaded_at=utcnow(),
    )


# --------------------------------------------------------------------------------------------- state


_state: AsnState | None = None  # None: never loaded (the enricher then leaves the fields empty)
_reloading = False


def reset() -> None:
    """Forget the loaded table (tests, settings change)."""
    global _state, _reloading
    _state = None
    _reloading = False


def current_state() -> AsnState | None:
    return _state


def current_table() -> AsnTable | None:
    st = _state
    return st.table if st is not None and st.available else None


def lookup_ip(ip: str | None) -> AsnRecord | None:
    table = current_table()
    return table.lookup(ip) if table is not None else None


def attribution() -> str:
    return get_settings().detection.asn_attribution.strip()


def status() -> dict[str, Any]:
    """Counts and state for a health check / the API; no paths, no row content."""
    paths = get_settings().detection.asn_csv_files
    st = _state
    if not paths:
        return {"status": "not_configured"}
    if st is None:
        return {"status": "loading", "reason": None}
    return {
        "status": "ok" if st.reason is None else "degraded",
        "reason": st.reason,
        "stale": st.stale,
        "ranges_v4": st.table.ranges_v4 if st.table else 0,
        "ranges_v6": st.table.ranges_v6 if st.table else 0,
        "files_ok": st.files_ok,
        "files_failed": st.files_failed,
        "unassigned_skipped": st.unassigned,
        "malformed_skipped": st.malformed,
        "overlapping_skipped": st.overlapping,
        "loaded_at": st.loaded_at.isoformat() if st.loaded_at else None,
    }


def reason() -> str | None:
    """Why no ASN data is available (``not_configured`` / ``loading`` / ``load_failed``); None when it is."""
    if not get_settings().detection.asn_csv_files:
        return REASON_NOT_CONFIGURED
    st = _state
    if st is None:
        return REASON_LOADING
    return None if st.available else (st.reason or REASON_LOAD_FAILED)


async def reload_now(*, force: bool = False) -> bool:
    """Re-read the configured files when any (path, mtime, size) changed (or ``force``). True when it (re)loaded.

    Parsing runs in a thread; the finished snapshot is swapped in by one assignment. Concurrent calls collapse into
    one (the loser returns False): the work is idempotent and the next tick checks again anyway.
    """
    global _state, _reloading
    paths = list(get_settings().detection.asn_csv_files)
    if not paths:
        if _state is not None and _state.reason != REASON_NOT_CONFIGURED:
            _state = None  # configuration removed at runtime: drop the table
        return False
    if _reloading:
        return False
    _reloading = True
    try:
        signature = await asyncio.to_thread(_signature, paths)
        previous = _state
        if not force and previous is not None and previous.signature == signature:
            return False
        new = await asyncio.to_thread(build_state, paths, signature)
        if not new.available and previous is not None and previous.available:
            # The files changed and now yield nothing (replaced by a broken file): keep the last good table.
            new = AsnState(
                signature=signature,
                table=previous.table,
                reason=new.reason or REASON_LOAD_FAILED,
                files_ok=new.files_ok,
                files_failed=new.files_failed,
                unassigned=new.unassigned,
                malformed=new.malformed,
                overlapping=new.overlapping,
                stale=True,
                loaded_at=previous.loaded_at,
            )
        _state = new
        _log_load(new, previous)
        return True
    finally:
        _reloading = False


def _log_load(new: AsnState, previous: AsnState | None) -> None:
    t = new.table
    counts = (
        f"{t.ranges_v4 if t else 0} IPv4 + {t.ranges_v6 if t else 0} IPv6 ranges, skipped "
        f"{new.unassigned} unassigned / {new.malformed} malformed / {new.overlapping} overlapping rows"
    )
    if new.reason is None:
        log.info("asn: loaded %s from %d file(s)", counts, new.files_ok)
        if new.malformed:
            log.warning("asn: %d malformed row(s) skipped (details are not logged)", new.malformed)
    elif new.stale:
        log.error("asn: reload failed (%s); keeping the previous table (%s)", new.reason, counts)
    else:
        log.error(
            "asn: no usable ASN data (%s: %d of %d configured file(s) failed; %s). Source addresses stay without ASN",
            new.reason,
            new.files_failed,
            new.files_ok + new.files_failed,
            counts,
        )


@on_startup
async def _load_at_startup() -> None:
    try:
        await reload_now(force=True)
    except Exception:  # a display-only enrichment must never stop the server from starting
        log.exception("asn: loading failed at start-up; continuing without ASN data")


@periodic(
    "asn.reload",
    RELOAD_CHECK_SECONDS,
    initial_delay=RELOAD_CHECK_SECONDS,
    enabled=lambda s: bool(s.detection.asn_csv_files),
)
async def _reload_if_changed() -> None:
    await reload_now()


# --------------------------------------------------------------------------------------------- enricher


@register_enricher
class AsnEnricher(Enricher):
    id = "asn"
    order = 56  # after ip_prefix (55), before campaign (60)

    async def enrich(self, events: list[Event]) -> None:
        table = current_table()
        seen: dict[str, AsnRecord | None] = {}  # one lookup per address per batch
        for e in events:
            if e.destination is not None:  # Endpoint is shared: a sender could put these on either side
                e.destination.asn = None
                e.destination.asn_org = None
            src = e.source
            if src is None:
                continue
            src.asn = None
            src.asn_org = None
            if table is None or not src.ip:
                continue
            if src.ip not in seen:
                seen[src.ip] = table.lookup(src.ip)
            rec = seen[src.ip]
            if rec is not None:
                src.asn = rec.asn
                src.asn_org = rec.org
