"""The retention purge: batch deletes and body scrubs, with a dry run (audit #80 A + C).

How a run works, and why:

* **One decision point**: every candidate row is checked against :class:`tokiwa.retention.protect.Protected`
  (built from the database at the start of the run) before it is touched.
* **Short transactions**: rows are taken in keyset-ordered pages of ``retention.batch_size`` (never ``OFFSET``, and
  never one huge ``NOT IN``: SQLite has a bound-parameter limit) and each page is its own transaction, followed by
  ``retention.pause_ms`` of sleep so ingest can take the SQLite write lock (its busy timeout is 30 s). A run stops
  after ``retention.max_run_seconds``; what is left goes to the next run.
* **Order**: biggest first (LLM call bodies, event bodies), then the row deletes, so a run that is cut short or a
  disk that is nearly full has made the most room first.
* **Event age** is ``timestamp < cutoff AND ingested_at < cutoff``: a backlog that a sensor re-sends after an outage
  carries old event times but is new data.
* **Pressure**: below ``retention.pressure_free_percent`` free (see :mod:`tokiwa.retention.capacity`) the run uses
  the ``pressure_*`` days for events, event bodies, actor sessions and LLM calls (never longer than the normal
  days). Alerts, incidents, the audit log, trips and the access log keep their normal setting.
* **Dry run** walks the same pages and counts, changing nothing: ``tokiwa retention run --dry-run`` and the first
  (delayed) run's log line use it.
* Every real run that changed something writes one audit entry (actor ``retention``).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_, select, text, update
from sqlalchemy import delete as sa_delete
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from tokiwa.audit import record_audit
from tokiwa.config import RetentionSettings, Settings, get_settings
from tokiwa.db.models.access import AccessLogRow
from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.deception import DeceptionTripRow
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.llm import LLMCallRow
from tokiwa.db.models.telemetry import ActorSessionRow, EventRow
from tokiwa.db.session import get_engine, session_scope
from tokiwa.retention import capacity
from tokiwa.retention.protect import OPEN_INCIDENT_STATUSES, Protected, load_protected
from tokiwa.settings_store import get_setting, set_setting
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

AUDIT_ACTOR = "retention"
STATE_KEY = "retention.state"  # settings_kv: {"last_run": {...}, "events_body_cursor": {...}}
BODY_SCRUBBED_TAG = "body_scrubbed"


# ---------------------------------------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Policy:
    """Effective retention in days (0 = keep) for one run."""

    pressure: bool
    events_days: int
    events_body_days: int
    actor_sessions_days: int
    llm_calls_body_days: int
    llm_calls_days: int
    alerts_days: int
    incidents_days: int
    audit_days: int
    deception_trips_days: int
    access_log_days: int

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _shorter(normal: int, pressure: int) -> int:
    """Pressure days: the shorter of the two, where 0 means "not set" for pressure and "for ever" for normal."""
    if pressure <= 0:
        return normal
    return pressure if normal <= 0 else min(normal, pressure)


def policy_for(cfg: RetentionSettings, *, pressure: bool) -> Policy:
    return Policy(
        pressure=pressure,
        events_days=_shorter(cfg.events_days, cfg.pressure_events_days) if pressure else cfg.events_days,
        events_body_days=(
            _shorter(cfg.events_body_days, cfg.pressure_events_body_days)
            if pressure
            else cfg.events_body_days
        ),
        actor_sessions_days=(
            _shorter(cfg.actor_sessions_days, cfg.pressure_actor_sessions_days)
            if pressure
            else cfg.actor_sessions_days
        ),
        llm_calls_body_days=(
            _shorter(cfg.llm_calls_body_days, cfg.pressure_llm_calls_body_days)
            if pressure
            else cfg.llm_calls_body_days
        ),
        llm_calls_days=(
            _shorter(cfg.llm_calls_days, cfg.pressure_llm_calls_days) if pressure else cfg.llm_calls_days
        ),
        alerts_days=cfg.alerts_days,
        incidents_days=cfg.incidents_days,
        audit_days=cfg.audit_days,
        deception_trips_days=cfg.deception_trips_days,
        access_log_days=cfg.access_log_days,
    )


# ---------------------------------------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------------------------------------
@dataclass
class StepResult:
    name: str
    table: str
    action: str  # "delete" | "scrub"
    days: int
    cutoff: datetime | None = None
    would: int = 0  # matched and not protected (dry run: what a real run would do; real run: what it did)
    protected: int = 0  # matched but kept because of the protected set
    truncated: bool = False  # stopped by the time budget

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "table": self.table,
            "action": self.action,
            "days": self.days,
            "cutoff": self.cutoff.isoformat() if self.cutoff else None,
            "rows": self.would,
            "protected": self.protected,
            "truncated": self.truncated,
        }


@dataclass
class PurgeReport:
    dry_run: bool
    pressure: bool
    started_at: datetime
    finished_at: datetime | None = None
    policy: dict[str, Any] = field(default_factory=dict)
    steps: list[StepResult] = field(default_factory=list)
    protected: dict[str, int] = field(default_factory=dict)
    reclaim: str | None = None
    capacity: dict[str, Any] = field(default_factory=dict)

    def total(self) -> int:
        return sum(s.would for s in self.steps)

    def counts(self) -> dict[str, int]:
        return {s.name: s.would for s in self.steps if s.would}

    def line(self) -> str:
        parts = [
            f"{s.name}={s.would}" + (f" (+{s.protected} protected)" if s.protected else "")
            for s in self.steps
        ]
        return ", ".join(parts) or "nothing"

    def as_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "pressure": self.pressure,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "policy": self.policy,
            "steps": [s.as_dict() for s in self.steps],
            "protected": self.protected,
            "reclaim": self.reclaim,
            "capacity": self.capacity,
        }


# ---------------------------------------------------------------------------------------------------------
# Sweeping
# ---------------------------------------------------------------------------------------------------------
@dataclass
class _Ctx:
    cfg: RetentionSettings
    dry_run: bool
    deadline: float | None
    protected: Protected
    now: datetime
    cursors: dict[str, Any]

    def out_of_time(self) -> bool:
        return self.deadline is not None and time.monotonic() > self.deadline


Row = Sequence[Any]  # (timestamp, id, *extras)


async def _sweep(
    ctx: _Ctx,
    step: StepResult,
    *,
    ts_col: Any,
    id_col: Any,
    where: ColumnElement[bool],
    extras: Sequence[Any] = (),
    is_protected: Callable[[Row], bool],
    apply: Callable[[AsyncSession, Sequence[Row]], Any] | None,
    start: tuple[datetime, str] | None = None,
) -> tuple[datetime, str] | None:
    """Page through the rows matching ``where`` in (timestamp, id) order; return the last position reached.

    ``apply`` receives the unprotected rows of one page inside that page's transaction.
    """
    last = start
    batch = ctx.cfg.batch_size
    while True:
        if ctx.out_of_time():
            step.truncated = True
            break
        async with session_scope() as s:
            stmt = select(ts_col, id_col, *extras).where(where)
            if last is not None:
                stmt = stmt.where(
                    or_(ts_col > last[0], and_(ts_col == last[0], id_col > last[1])),
                )
            rows = list((await s.execute(stmt.order_by(ts_col, id_col).limit(batch))).all())
            if not rows:
                break
            last = (rows[-1][0], rows[-1][1])
            todo = [r for r in rows if not is_protected(r)]
            step.protected += len(rows) - len(todo)
            step.would += len(todo)
            if todo and apply is not None and not ctx.dry_run:
                await apply(s, todo)
        if len(rows) < batch:
            break
        if not ctx.dry_run and ctx.cfg.pause_ms:
            await asyncio.sleep(ctx.cfg.pause_ms / 1000)
    return last


def _cutoff(ctx: _Ctx, days: int) -> datetime | None:
    return ctx.now - timedelta(days=days) if days > 0 else None


def _delete_by_ids(model: Any) -> Callable[[AsyncSession, Sequence[Row]], Any]:
    async def apply(s: AsyncSession, rows: Sequence[Row]) -> None:
        ids = [r[1] for r in rows]
        for i in range(0, len(ids), 500):
            await s.execute(sa_delete(model).where(model.id.in_(ids[i : i + 500])))

    return apply


def scrub_event_data(data: dict[str, Any]) -> bool:
    """Remove the large forensics-only fields from an event document in place; True if anything went."""
    changed = False
    if data.pop("raw", None) is not None:
        changed = True
    http = data.get("http")
    if isinstance(http, dict):
        for key in ("request_body", "headers", "header_order"):
            if http.pop(key, None):
                changed = True
    llm_app = data.get("llm_app")
    if isinstance(llm_app, dict) and llm_app.pop("prompt", None):
        changed = True
    return changed


async def _scrub_events(s: AsyncSession, rows: Sequence[Row]) -> None:
    updates = []
    for _ts, event_id, data, tags in rows:
        if not isinstance(data, dict):
            continue
        new = dict(data)
        if not scrub_event_data(new):
            continue
        new_tags = list(tags or [])
        if BODY_SCRUBBED_TAG not in new_tags:
            new_tags.append(BODY_SCRUBBED_TAG)
        new["tags"] = new_tags
        updates.append({"id": event_id, "data": new, "tags": new_tags})
    if updates:
        await s.execute(update(EventRow), updates)


async def _scrub_llm(s: AsyncSession, rows: Sequence[Row]) -> None:
    ids = [r[1] for r in rows]
    for i in range(0, len(ids), 500):
        await s.execute(
            update(LLMCallRow)
            .where(LLMCallRow.id.in_(ids[i : i + 500]))
            .values(request_redacted=None, response_text=None)
        )


async def _delete_incidents(s: AsyncSession, rows: Sequence[Row]) -> None:
    ids = [r[1] for r in rows]
    for i in range(0, len(ids), 500):
        chunk = ids[i : i + 500]
        # what is left of their alerts / sessions must not point at an incident that no longer exists
        await s.execute(update(AlertRow).where(AlertRow.incident_id.in_(chunk)).values(incident_id=None))
        await s.execute(
            update(ActorSessionRow).where(ActorSessionRow.incident_id.in_(chunk)).values(incident_id=None)
        )
        await s.execute(sa_delete(IncidentRow).where(IncidentRow.id.in_(chunk)))


async def _steps(ctx: _Ctx, pol: Policy, report: PurgeReport) -> None:
    prot = ctx.protected

    def add(name: str, table: str, action: str, days: int) -> StepResult:
        step = StepResult(name, table, action, days, _cutoff(ctx, days))
        report.steps.append(step)
        return step

    # 1. LLM call bodies (the biggest part of the database)
    if (c := _cutoff(ctx, pol.llm_calls_body_days)) is not None:
        step = add("llm_calls.bodies", "llm_calls", "scrub", pol.llm_calls_body_days)
        await _sweep(
            ctx,
            step,
            ts_col=LLMCallRow.created_at,
            id_col=LLMCallRow.id,
            where=and_(
                LLMCallRow.created_at < c,
                or_(LLMCallRow.request_redacted.is_not(None), LLMCallRow.response_text.is_not(None)),
            ),
            extras=[LLMCallRow.related],
            is_protected=lambda r: prot.llm_call_protected(r[2]),
            apply=_scrub_llm,
        )

    # 2. event bodies; the cursor remembers how far earlier runs got (scrubbed rows cannot be told apart in SQL)
    if (c := _cutoff(ctx, pol.events_body_days)) is not None and not ctx.out_of_time():
        step = add("events.bodies", "events", "scrub", pol.events_body_days)
        saved = ctx.cursors.get("events_body_cursor") or {}
        start = None
        if saved.get("ts"):
            start = (datetime.fromisoformat(saved["ts"]), str(saved.get("id", "")))
        last = await _sweep(
            ctx,
            step,
            ts_col=EventRow.timestamp,
            id_col=EventRow.id,
            where=and_(EventRow.timestamp < c, _ingested_before(c)),
            extras=[EventRow.data, EventRow.tags],
            is_protected=lambda r: r[1] in prot.event_ids,
            apply=_scrub_events,
            start=start,
        )
        if last is not None and not ctx.dry_run:
            ctx.cursors["events_body_cursor"] = {"ts": last[0].isoformat(), "id": last[1]}

    # 3. row deletes
    if (c := _cutoff(ctx, pol.events_days)) is not None and not ctx.out_of_time():
        step = add("events", "events", "delete", pol.events_days)
        await _sweep(
            ctx,
            step,
            ts_col=EventRow.timestamp,
            id_col=EventRow.id,
            where=and_(EventRow.timestamp < c, _ingested_before(c)),
            is_protected=lambda r: r[1] in prot.event_ids,
            apply=_delete_by_ids(EventRow),
        )
    if (c := _cutoff(ctx, pol.llm_calls_days)) is not None and not ctx.out_of_time():
        step = add("llm_calls", "llm_calls", "delete", pol.llm_calls_days)
        await _sweep(
            ctx,
            step,
            ts_col=LLMCallRow.created_at,
            id_col=LLMCallRow.id,
            where=LLMCallRow.created_at < c,
            extras=[LLMCallRow.related],
            is_protected=lambda r: prot.llm_call_protected(r[2]),
            apply=_delete_by_ids(LLMCallRow),
        )
    if (c := _cutoff(ctx, pol.actor_sessions_days)) is not None and not ctx.out_of_time():
        step = add("actor_sessions", "actor_sessions", "delete", pol.actor_sessions_days)
        await _sweep(
            ctx,
            step,
            ts_col=ActorSessionRow.last_seen,
            id_col=ActorSessionRow.id,
            where=ActorSessionRow.last_seen < c,
            extras=[ActorSessionRow.incident_id],
            is_protected=lambda r: bool(r[2]) and r[2] in prot.incident_ids,
            apply=_delete_by_ids(ActorSessionRow),
        )
    if (c := _cutoff(ctx, pol.alerts_days)) is not None and not ctx.out_of_time():
        step = add("alerts", "alerts", "delete", pol.alerts_days)
        await _sweep(
            ctx,
            step,
            ts_col=AlertRow.last_seen,
            id_col=AlertRow.id,
            where=AlertRow.last_seen < c,
            is_protected=lambda r: r[1] in prot.alert_ids,
            apply=_delete_by_ids(AlertRow),
        )
    if (c := _cutoff(ctx, pol.incidents_days)) is not None and not ctx.out_of_time():
        step = add("incidents", "incidents", "delete", pol.incidents_days)
        await _sweep(
            ctx,
            step,
            ts_col=IncidentRow.last_seen,
            id_col=IncidentRow.id,
            where=and_(IncidentRow.last_seen < c, IncidentRow.status.not_in(OPEN_INCIDENT_STATUSES)),
            is_protected=lambda r: r[1] in prot.incident_ids,
            apply=_delete_incidents,
        )
    if (c := _cutoff(ctx, pol.deception_trips_days)) is not None and not ctx.out_of_time():
        step = add("deception_trips", "deception_trips", "delete", pol.deception_trips_days)
        await _sweep(
            ctx,
            step,
            ts_col=DeceptionTripRow.timestamp,
            id_col=DeceptionTripRow.id,
            where=DeceptionTripRow.timestamp < c,
            is_protected=lambda r: False,
            apply=_delete_by_ids(DeceptionTripRow),
        )
    if (c := _cutoff(ctx, pol.access_log_days)) is not None and not ctx.out_of_time():
        step = add("access_log", "access_log", "delete", pol.access_log_days)
        await _sweep(
            ctx,
            step,
            ts_col=AccessLogRow.created_at,
            id_col=AccessLogRow.id,
            where=AccessLogRow.created_at < c,
            is_protected=lambda r: False,
            apply=_delete_by_ids(AccessLogRow),
        )
    if (c := _cutoff(ctx, pol.audit_days)) is not None and not ctx.out_of_time():
        step = add("audit_log", "audit_log", "delete", pol.audit_days)
        await _sweep(
            ctx,
            step,
            ts_col=AuditRow.created_at,
            id_col=AuditRow.id,
            where=AuditRow.created_at < c,
            is_protected=lambda r: False,
            apply=_delete_by_ids(AuditRow),
        )


def _ingested_before(cutoff: datetime) -> ColumnElement[bool]:
    return or_(EventRow.ingested_at.is_(None), EventRow.ingested_at < cutoff)


# ---------------------------------------------------------------------------------------------------------
# Space reclaim (SQLite)
# ---------------------------------------------------------------------------------------------------------
async def reclaim_sqlite(cfg: RetentionSettings, deadline: float | None) -> str | None:
    """Give free pages back to the OS in small steps, when the database has ``auto_vacuum=INCREMENTAL``.

    A full ``VACUUM`` is deliberately not done here: it needs about the database's size in free disk space and an
    exclusive lock, which is exactly what a nearly full disk lacks (``tokiwa retention vacuum`` does it on request).
    Databases created before this feature have ``auto_vacuum=NONE``: their free pages are reused by new rows but the
    file stays as large as it was.
    """
    if capacity.is_postgres() or capacity.sqlite_file() is None:
        return None
    engine = get_engine()
    async with engine.connect() as conn:
        mode = (await conn.execute(text("PRAGMA auto_vacuum"))).scalar_one()
        free = (await conn.execute(text("PRAGMA freelist_count"))).scalar_one()
    if not free:
        return None
    if mode != 2:
        return (
            f"{free} free pages are reused by new rows but the file does not shrink "
            "(auto_vacuum is off for this database; `tokiwa retention vacuum` converts it and returns the space)"
        )
    released = 0
    while free and (deadline is None or time.monotonic() < deadline):
        async with engine.begin() as conn:
            await conn.execute(text("PRAGMA incremental_vacuum(2000)"))
            free = (await conn.execute(text("PRAGMA freelist_count"))).scalar_one()
        released += 2000
        await asyncio.sleep(cfg.pause_ms / 1000)
    return f"incremental_vacuum: about {released} pages returned to the OS" + (
        f", {free} still free" if free else ""
    )


# ---------------------------------------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------------------------------------
async def load_state() -> dict[str, Any]:
    return await get_setting(STATE_KEY)


async def run_purge(
    *,
    dry_run: bool = False,
    force_pressure: bool | None = None,
    time_limit: float | None = -1.0,
    settings: Settings | None = None,
) -> PurgeReport:
    """Run one purge. ``time_limit``: seconds (default ``retention.max_run_seconds``), ``None`` = unlimited."""
    cfg = (settings or get_settings()).retention
    state = await capacity.refresh_full()
    pressure = state.pressure if force_pressure is None else force_pressure
    pol = policy_for(cfg, pressure=pressure)
    now = utcnow()
    report = PurgeReport(dry_run=dry_run, pressure=pressure, started_at=now, policy=pol.as_dict())
    report.capacity = state.as_dict()
    limit = cfg.max_run_seconds if time_limit is not None and time_limit < 0 else time_limit
    deadline = None if limit is None else time.monotonic() + limit
    saved = await load_state()
    cursors = {"events_body_cursor": saved.get("events_body_cursor")}

    trips_cutoff = _cutoff(_Ctx(cfg, dry_run, None, Protected(), now, {}), pol.deception_trips_days)
    async with session_scope() as s:
        protected = await load_protected(s, trips_cutoff=trips_cutoff)
    report.protected = protected.summary()
    ctx = _Ctx(cfg, dry_run, deadline, protected, now, cursors)
    await _steps(ctx, pol, report)

    if not dry_run:
        report.reclaim = await reclaim_sqlite(cfg, deadline)
        report.capacity = (await capacity.refresh_full()).as_dict()
    report.finished_at = utcnow()
    if not dry_run:
        await _record(report, cursors)
    return report


async def _record(report: PurgeReport, cursors: dict[str, Any]) -> None:
    try:
        await set_setting(
            STATE_KEY, {"last_run": report.as_dict(), "events_body_cursor": cursors.get("events_body_cursor")}
        )
        if report.total():
            await record_audit(
                AUDIT_ACTOR,
                "retention.purge",
                None,
                {"counts": report.counts(), "pressure": report.pressure, "protected": report.protected},
            )
    except Exception:
        log.exception("retention: could not record the run")
