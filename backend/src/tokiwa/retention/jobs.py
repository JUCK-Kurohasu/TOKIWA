"""Periodic jobs: the purge and the capacity refresh. Imported by ``api/routes/retention.py`` so they register.

Why the first purge waits: the update that brings retention to an existing installation can delete months of data
on its first run. For ``retention.initial_delay_minutes`` after the *process* started the job only measures and
logs what it would remove (at WARNING, once), so the operator can read it, run ``tokiwa retention run --dry-run`` and
change the settings before anything is deleted. The CLI (``tokiwa retention run``) is not delayed: somebody asked
for it. (``POST /system/jobs/retention.purge/run`` is the same job and cannot tell a manual run from a scheduled one,
so it only plans during the delay.)
"""

from __future__ import annotations

import logging
import time

from tokiwa.config import get_settings
from tokiwa.retention import capacity
from tokiwa.retention.purge import PurgeReport, run_purge
from tokiwa.runtime import on_startup, periodic

log = logging.getLogger(__name__)

_started: float | None = None
_plan_logged = False


@on_startup
async def _remember_start() -> None:
    global _started, _plan_logged
    _started = time.monotonic()
    _plan_logged = False
    cfg = get_settings().retention
    if cfg.enabled:
        log.info(
            "retention: enabled (events %sd, llm_calls bodies %sd / rows %sd, alerts %sd, incidents %sd, audit %s); "
            "the first purge runs %.0f min after start - preview: `tokiwa retention run --dry-run`",
            cfg.events_days or "keep",
            cfg.llm_calls_body_days or "keep",
            cfg.llm_calls_days or "keep",
            cfg.alerts_days or "keep",
            cfg.incidents_days or "keep",
            f"{cfg.audit_days}d" if cfg.audit_days else "kept",
            cfg.initial_delay_minutes,
        )
    else:
        log.info("retention: disabled (retention.enabled=false); nothing is purged")


def _uptime_minutes() -> float:
    return 0.0 if _started is None else (time.monotonic() - _started) / 60.0


def log_plan(report: PurgeReport, *, first: bool) -> None:
    if first:
        log.log(
            logging.WARNING if report.total() else logging.INFO,
            "retention: the first purge will run in about %.0f min and would remove: %s (kept because open work "
            "depends on it: %s). Preview: `tokiwa retention run --dry-run`; to keep data longer, raise "
            "retention.*_days (0 = keep) or set retention.enabled=false",
            max(0.0, get_settings().retention.initial_delay_minutes - _uptime_minutes()),
            report.line(),
            report.protected,
        )


@periodic("retention.purge", every_seconds=lambda s: s.retention.interval_minutes * 60, initial_delay=30)
async def purge_job() -> None:
    global _plan_logged
    cfg = get_settings().retention
    if not cfg.enabled:
        return
    if _uptime_minutes() < cfg.initial_delay_minutes:
        if not _plan_logged:
            _plan_logged = True
            report = await run_purge(dry_run=True, time_limit=60.0)
            log_plan(report, first=True)
        return
    report = await run_purge()
    level = logging.INFO if report.total() else logging.DEBUG
    log.log(
        level,
        "retention: %s%s (%s)",
        "purged" if report.total() else "nothing to purge",
        " under disk pressure" if report.pressure else "",
        report.line(),
    )
    if report.reclaim:
        log.info("retention: %s", report.reclaim)
    if any(s.truncated for s in report.steps):
        log.warning("retention: the run hit retention.max_run_seconds; the rest follows in the next run")


@periodic("retention.capacity", every_seconds=30.0, initial_delay=10)
async def capacity_job() -> None:
    """Keeps the capacity state fresh with the database-side numbers (the ingest path only re-reads the disk)."""
    await capacity.refresh_full()
