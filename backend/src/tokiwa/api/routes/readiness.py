"""Readiness and retention status for operators (audit #171, #80).

``GET /api/v1/health/ready`` (any signed-in user) answers "can this server take telemetry right now?": a small write to
the database, free space, and the recent ingest failure rate. The unauthenticated ``GET /api/v1/health`` is not
touched: it keeps answering ``{"status": "ok"}`` (#93: no information for scanners, #177: a probe that fails would
make Docker restart a server whose problem is a full disk, which a restart cannot fix). Point monitoring at this
route with a token; ``?strict=true`` makes it answer 503 when degraded, for tools that only look at the status
code (not for the container HEALTHCHECK).

Audit #79 added ``llm_budget`` (degraded once the daily budget is used up), ``triage_backlog`` and ``sensors_silent``
(numbers only, never degraded: one silent sensor must not make ``?strict=true`` answer 503; the ``system.*`` alerts
carry that signal). :func:`collect_checks` is shared with ``GET /api/v1/metrics``.

This module also imports :mod:`tokiwa.retention.jobs` and :mod:`tokiwa.selfmon.jobs` so that the purge / capacity /
self-monitoring jobs are registered whenever the API is built (``runtime.SERVICE_PACKAGES`` is not extended).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Query, Response, status
from sqlalchemy.exc import SQLAlchemyError

from tokiwa.api.deps import AdminUser, CurrentUser
from tokiwa.config import get_settings
from tokiwa.db.models.core import SettingRow
from tokiwa.db.session import session_scope
from tokiwa.retention import capacity, ingest_guard, jobs
from tokiwa.retention.purge import load_state, run_purge
from tokiwa.selfmon import jobs as selfmon_jobs
from tokiwa.selfmon.checks import backlog_exceeded, triage_backlog_status
from tokiwa.selfmon.silence import silent_tokens
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["system"])

PROBE_KEY = "health.ready_probe"
PROBE_TIMEOUT_S = 5.0
_ = (jobs, selfmon_jobs)  # imported for their @periodic / @on_startup registrations


async def _write_probe() -> dict[str, Any]:
    """One tiny committed write (a fixed ``settings_kv`` row): a full disk or a read-only database fails here."""

    async def probe() -> None:
        async with session_scope() as session:
            row = await session.get(SettingRow, PROBE_KEY)
            now = utcnow()
            if row is None:
                session.add(SettingRow(key=PROBE_KEY, value={"at": now.isoformat()}, updated_at=now))
            else:
                row.value = {"at": now.isoformat()}
                row.updated_at = now

    try:
        await asyncio.wait_for(probe(), PROBE_TIMEOUT_S)
    except TimeoutError:
        return {
            "status": "degraded",
            "detail": f"no commit within {PROBE_TIMEOUT_S:.0f}s (locked or stalled)",
        }
    except SQLAlchemyError as exc:
        return {"status": "degraded", "detail": f"write failed ({type(exc).__name__})"}
    return {"status": "ok"}


def _disk_check(state: capacity.CapacityState) -> dict[str, Any]:
    cfg = get_settings().retention
    out: dict[str, Any] = state.as_dict()
    if state.free_fraction is None:
        out["status"] = "unknown"
        return out
    out["status"] = "degraded" if state.pressure or state.degraded else "ok"
    out["pressure_free_percent"] = cfg.pressure_free_percent
    out["degraded_free_percent"] = cfg.degraded_free_percent
    out["slimmed_events"] = capacity.slimmed_total()
    since = capacity.degraded_since()
    out["degraded_since"] = since.isoformat() if since else None
    return out


def _ingest_check() -> dict[str, Any]:
    cfg = get_settings().retention
    total, failed = ingest_guard.window_stats(cfg.ready_ingest_window_seconds)
    ratio = failed / total if total else 0.0
    bad = total >= cfg.ready_ingest_min_requests and ratio >= cfg.ready_ingest_failure_ratio
    return {
        "status": "degraded" if bad else "ok",
        "window_seconds": cfg.ready_ingest_window_seconds,
        "requests": total,
        "failures": failed,
        "failure_ratio": round(ratio, 3),
    }


async def _llm_budget_check() -> dict[str, Any]:
    """Degraded once the daily LLM budget is used up (triage then falls back to rules; detection is unaffected)."""
    from tokiwa.llm.gateway import budget_status

    try:
        b = await budget_status()
    except Exception:
        log.exception("readiness: budget status failed")
        return {"status": "unknown"}
    return {
        "status": "degraded" if b.exceeded else "ok",
        "enforced": b.enforced,
        "budget_usd": b.budget_usd,
        "spent_usd": b.spent_usd,
        "ratio": b.ratio,
        "db_ok": b.db_ok,
        "pending_audit_rows": b.pending_audit_rows,
    }


async def _triage_backlog_check() -> dict[str, Any]:
    """Informational: how many alerts wait for a verdict. Never degraded (the alert system.triage_backlog is the signal)."""
    settings = get_settings()
    if not settings.triage.auto_triage:
        return {"status": "ok", "auto_triage": False}
    try:
        b = await triage_backlog_status(utcnow())
    except Exception:
        log.exception("readiness: triage backlog failed")
        return {"status": "unknown"}
    return {
        "status": "ok",
        "auto_triage": True,
        "count": b.count,
        "oldest_age_seconds": None if b.oldest_age_seconds is None else round(b.oldest_age_seconds),
        "over_threshold": backlog_exceeded(b, settings.selfmon),
    }


async def _sensors_silent_check() -> dict[str, Any]:
    """Informational: how many sensor tokens are silent right now. Never degraded: one sensor down must not make
    ``?strict=true`` answer 503 for a server that is taking telemetry fine (the alert system.sensor_silent is the signal)."""
    try:
        silent = await silent_tokens()
    except Exception:
        log.exception("readiness: silent sensors failed")
        return {"status": "unknown"}
    return {"status": "ok", "count": len(silent), "silence_minutes": get_settings().selfmon.silence_minutes}


async def collect_checks() -> dict[str, dict[str, Any]]:
    """Every readiness check (also read by ``GET /api/v1/metrics``)."""
    state = await capacity.refresh_full()
    return {
        "database_write": await _write_probe(),
        "storage": _disk_check(state),
        "ingest": _ingest_check(),
        "llm_budget": await _llm_budget_check(),
        "triage_backlog": await _triage_backlog_check(),
        "sensors_silent": await _sensors_silent_check(),
    }


@router.get("/health/ready")
async def ready(
    user: CurrentUser,
    response: Response,
    strict: Annotated[bool, Query(description="answer 503 instead of 200 when degraded")] = False,
) -> dict[str, Any]:
    checks = await collect_checks()
    degraded = any(c.get("status") == "degraded" for c in checks.values())
    if degraded and strict:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {"status": "degraded" if degraded else "ok", "checks": checks}


@router.get("/retention/status")
async def retention_status(
    admin: AdminUser, plan: bool = False, pressure: bool | None = None
) -> dict[str, Any]:
    """Policy, capacity, the last purge run; ``?plan=true`` also counts what the next run would remove (reads only)."""
    cfg = get_settings().retention
    state = await capacity.refresh_full()
    out: dict[str, Any] = {
        "enabled": cfg.enabled,
        "capacity": state.as_dict(),
        "last_run": (await load_state()).get("last_run"),
        "settings": cfg.model_dump(mode="json"),
    }
    if plan:
        out["plan"] = (await run_purge(dry_run=True, force_pressure=pressure, time_limit=60.0)).as_dict()
    return out
