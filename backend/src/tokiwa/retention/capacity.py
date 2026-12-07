"""How full is the storage, and what to do about it (audit #80 C, #171 b).

Three consumers read the same cached :class:`CapacityState`:

* the purge job switches to the ``retention.pressure_*`` retention when ``pressure`` is set (bodies first),
* ingest stores events without their large fields while ``degraded`` is set (:func:`slim_event`), and
* ``GET /api/v1/health/ready`` shows the numbers.

What is measured, and why it is what it is:

* **SQLite**: free space of the volume that holds the database file, plus the pages SQLite itself has free inside
  the file (``PRAGMA freelist_count``). After a purge the file does not shrink and the volume gains nothing, but
  those pages are reused by new rows, so they count as available - without this the pressure would never lift after a
  purge and every run would delete again. Returning the space to the OS needs ``tokiwa retention vacuum``.
* **PostgreSQL**: the application cannot see the server's disk. ``retention.max_db_mb`` (``pg_database_size``) is a
  size cap instead, or ``retention.disk_path`` names a mounted path on the same volume. A delete does not lower
  ``pg_database_size`` until a ``VACUUM FULL`` / ``pg_repack``; autovacuum only makes the space reusable. So with a cap on
  PostgreSQL the pressure state persists after a purge until that is done; docs/deploy.md section 13 says so.
* Without any of these the state is "unknown": nothing is degraded and no pressure is assumed.

Everything here is cheap enough to call per ingest request: the numbers are cached (``CACHE_TTL_S``) and the
refresh is one ``statvfs`` plus a few ``stat`` calls. The database queries (freelist, ``pg_database_size``) only run
in :func:`refresh_full` (the periodic job, the purge, readiness).
"""

from __future__ import annotations

import logging
import os
import shutil
import time
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import make_url

from tokiwa.config import RetentionSettings, get_settings
from tokiwa.schemas.events import Event
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

CACHE_TTL_S = 15.0
HYSTERESIS_POINTS = (
    1.0  # a state set below N percent is left again at N + 1 percent (no flapping at the edge)
)
DEGRADED_TAG = "storage_degraded"
DEGRADED_LABEL = "ingest.storage"  # server-owned prefix: a sender's own ingest.* labels are dropped at ingest
DEGRADED_LABEL_VALUE = "degraded"


@dataclass(frozen=True)
class CapacityState:
    measured_at: datetime | None = None
    source: str = "unknown"  # "disk" | "db_size" | "disk+db_size" | "unknown"
    free_fraction: float | None = None  # 0..1, None = unknown
    disk_total_bytes: int | None = None
    disk_free_bytes: int | None = None
    db_bytes: int | None = None
    reusable_bytes: int = 0  # SQLite free pages inside the database file
    pressure: bool = False  # purge with retention.pressure_*
    degraded: bool = False  # store events without their large fields

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "free_percent": None if self.free_fraction is None else round(self.free_fraction * 100, 2),
            "disk_total_bytes": self.disk_total_bytes,
            "disk_free_bytes": self.disk_free_bytes,
            "db_bytes": self.db_bytes,
            "reusable_bytes": self.reusable_bytes,
            "pressure": self.pressure,
            "degraded": self.degraded,
            "measured_at": self.measured_at.isoformat() if self.measured_at else None,
        }


_state = CapacityState()
_measured_mono: float | None = None
_slimmed_total = 0  # events stored without large fields since the process started
_degraded_since: datetime | None = None


def reset() -> None:
    """Forget the cached state (tests, settings reload)."""
    global _state, _measured_mono, _slimmed_total, _degraded_since
    _state = CapacityState()
    _measured_mono = None
    _slimmed_total = 0
    _degraded_since = None


def slimmed_total() -> int:
    return _slimmed_total


def degraded_since() -> datetime | None:
    return _degraded_since


def set_state_for_tests(state: CapacityState) -> None:
    """Pin the state (fresh for ``CACHE_TTL_S``)."""
    global _state, _measured_mono
    _state = state
    _measured_mono = time.monotonic()


# ---------------------------------------------------------------------------------------------------------
# Measuring
# ---------------------------------------------------------------------------------------------------------
def sqlite_file() -> Path | None:
    url = make_url(get_settings().database.url)
    if url.get_backend_name() != "sqlite" or url.database in (None, "", ":memory:"):
        return None
    return Path(url.database)


def is_postgres() -> bool:
    return make_url(get_settings().database.url).get_backend_name().startswith("postgres")


def db_file_bytes(path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            total += os.stat(str(path) + suffix).st_size
        except OSError:
            continue
    return total


def _fraction_below(percent: float, was: bool, free_fraction: float | None) -> bool:
    if free_fraction is None or percent <= 0:
        return False
    limit = percent + (HYSTERESIS_POINTS if was else 0.0)
    return free_fraction * 100.0 < limit


def _compute(
    cfg: RetentionSettings, prev: CapacityState, *, db_bytes: int | None, reusable: int
) -> CapacityState:
    sqlite = sqlite_file()
    disk_path = cfg.disk_path or (sqlite.parent if sqlite else None)
    fractions: list[float] = []
    sources: list[str] = []
    total = free = None
    if disk_path is not None:
        try:
            usage = shutil.disk_usage(disk_path if disk_path.exists() else disk_path.parent)
        except OSError:
            log.debug("capacity: cannot stat %s", disk_path, exc_info=True)
        else:
            total, free = usage.total, usage.free
            if total > 0:
                fractions.append(min(1.0, (free + reusable) / total))
                sources.append("disk")
    if sqlite is not None:
        db_bytes = db_file_bytes(sqlite)
    if cfg.max_db_mb > 0 and db_bytes is not None:
        cap = cfg.max_db_mb * 1024 * 1024
        fractions.append(max(0.0, 1.0 - max(0, db_bytes - reusable) / cap))
        sources.append("db_size")
    fraction = min(fractions) if fractions else None
    return CapacityState(
        measured_at=utcnow(),
        source="+".join(sources) if sources else "unknown",
        free_fraction=fraction,
        disk_total_bytes=total,
        disk_free_bytes=free,
        db_bytes=db_bytes,
        reusable_bytes=reusable,
        pressure=_fraction_below(cfg.pressure_free_percent, prev.pressure, fraction),
        degraded=_fraction_below(cfg.degraded_free_percent, prev.degraded, fraction),
    )


def _store(new: CapacityState) -> CapacityState:
    global _state, _measured_mono, _degraded_since
    if new.degraded and not _state.degraded:
        _degraded_since = utcnow()
        log.warning(
            "capacity: free space is %.1f%% (below retention.degraded_free_percent): new events are stored "
            "without raw record / request body / headers until it recovers",
            (new.free_fraction or 0) * 100,
        )
    elif _state.degraded and not new.degraded:
        _degraded_since = None
        log.warning("capacity: free space recovered; events are stored in full again")
    if new.pressure and not _state.pressure:
        log.warning(
            "capacity: free space is %.1f%% (below retention.pressure_free_percent): the purge uses the "
            "shortened pressure_* retention",
            (new.free_fraction or 0) * 100,
        )
    _state = new
    _measured_mono = time.monotonic()
    return new


def current() -> CapacityState:
    """The cached state, re-measured (cheap, synchronous part only) when it is older than ``CACHE_TTL_S``."""
    if _measured_mono is None or time.monotonic() - _measured_mono > CACHE_TTL_S:
        cfg = get_settings().retention
        try:
            _store(_compute(cfg, _state, db_bytes=_state.db_bytes, reusable=_state.reusable_bytes))
        except Exception:
            log.exception("capacity: measurement failed")
            _store(replace(_state, measured_at=utcnow()))
    return _state


async def _sqlite_reusable_bytes() -> int:
    from tokiwa.db.session import get_engine

    async with get_engine().connect() as conn:
        pages = (await conn.execute(text("PRAGMA freelist_count"))).scalar_one()
        size = (await conn.execute(text("PRAGMA page_size"))).scalar_one()
    return int(pages) * int(size)


async def _pg_database_bytes() -> int:
    from tokiwa.db.session import get_engine

    async with get_engine().connect() as conn:
        return int((await conn.execute(text("SELECT pg_database_size(current_database())"))).scalar_one())


async def refresh_full() -> CapacityState:
    """Measure including the database's own numbers (freelist / ``pg_database_size``). Never raises."""
    cfg = get_settings().retention
    reusable = _state.reusable_bytes
    db_bytes: int | None = _state.db_bytes
    try:
        if sqlite_file() is not None:
            reusable = await _sqlite_reusable_bytes()
        elif is_postgres() and cfg.max_db_mb > 0:
            db_bytes = await _pg_database_bytes()
    except Exception:
        log.warning("capacity: database size query failed; using the last known values", exc_info=True)
    try:
        return _store(_compute(cfg, _state, db_bytes=db_bytes, reusable=reusable))
    except Exception:
        log.exception("capacity: measurement failed")
        return _state


# ---------------------------------------------------------------------------------------------------------
# Degraded storage
# ---------------------------------------------------------------------------------------------------------
def storage_degraded() -> bool:
    return current().degraded


def slim_event(e: Event) -> Event:
    """A copy of ``e`` without its large, forensics-only fields, marked with the tag and label.

    Called by the store *after* detection has run on the full event, so detection and alerts are unaffected. What
    goes: ``raw`` (original record), ``http.request_body`` / ``headers`` / ``header_order`` and ``llm_app.prompt``.
    What stays: every indexed column and the small fields (UA, path, query, status, tags, labels). The in-memory
    event (bus subscribers, correlation) is not modified.
    """
    global _slimmed_total
    update: dict[str, Any] = {
        "raw": None,
        "tags": e.tags if DEGRADED_TAG in e.tags else [*e.tags, DEGRADED_TAG],
        "labels": {**e.labels, DEGRADED_LABEL: DEGRADED_LABEL_VALUE},
    }
    if e.http is not None and (e.http.request_body or e.http.headers or e.http.header_order):
        update["http"] = e.http.model_copy(update={"request_body": None, "headers": {}, "header_order": []})
    if e.llm_app is not None and e.llm_app.prompt:
        update["llm_app"] = e.llm_app.model_copy(update={"prompt": None})
    _slimmed_total += 1
    return e.model_copy(update=update)
