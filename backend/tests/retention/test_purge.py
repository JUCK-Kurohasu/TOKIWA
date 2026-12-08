"""The retention purge (audit #80): what goes, what is never touched, dry run, pressure, the start delay."""

from __future__ import annotations

import logging
import time
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import func, select

from tokiwa.config import Settings, reset_settings_cache
from tokiwa.db.models.access import AccessLogRow
from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.deception import DeceptionTripRow
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.llm import LLMCallRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.models.telemetry import ActorSessionRow, EventRow
from tokiwa.db.session import session_scope
from tokiwa.pipeline.store import store_events
from tokiwa.retention import capacity, jobs
from tokiwa.retention.purge import run_purge
from tokiwa.schemas.events import Endpoint, Event, EventKind, HttpInfo
from tokiwa.util import utcnow

pytestmark = pytest.mark.usefixtures("db")

OLD = timedelta(days=400)
MID = timedelta(days=10)


def _event(
    tag: str, age: timedelta, *, body: str | None = None, ingested_ago: timedelta | None = None
) -> Event:
    ts = utcnow() - age
    e = Event(
        id=f"ev-{tag}",
        timestamp=ts,
        kind=EventKind.HTTP,
        dataset="gate.http",
        source=Endpoint(ip="203.0.113.9"),
        http=HttpInfo(method="POST", path="/x", request_body=body, headers={"x-a": "b"} if body else {}),
        raw={"line": "original"} if body else None,
    )
    e.ingested_at = utcnow() - (ingested_ago if ingested_ago is not None else age)
    return e


def _alert(
    aid: str, *, evidence: list[str], incident: str | None = None, detector: str = "d", age: timedelta = OLD
) -> AlertRow:
    return AlertRow(
        id=aid, fingerprint=aid, rule_id="r", detector=detector, title="t", severity="high", category="web_attack",
        evidence_event_ids=evidence, incident_id=incident, first_seen=utcnow() - age, last_seen=utcnow() - age,
    )  # fmt: skip


def _incident(iid: str, status: str, age: timedelta = OLD) -> IncidentRow:
    return IncidentRow(
        id=iid, title="i", severity="high", status=status, category="web_attack",
        first_seen=utcnow() - age, last_seen=utcnow() - age,
    )  # fmt: skip


def _llm(cid: str, age: timedelta, related: dict[str, str] | None = None) -> LLMCallRow:
    return LLMCallRow(
        id=cid, created_at=utcnow() - age, provider="mock", model="m", tier="fast", purpose="triage",
        prompt_version="v", status="ok", related=related or {}, request_redacted="prompt " * 50,
        response_text="response " * 50,
    )  # fmt: skip


def _action(
    aid: str, status: str, *, incident: str | None = None, alert: str | None = None
) -> ResponseActionRow:
    return ResponseActionRow(
        id=aid, action_type="block_ip", target="203.0.113.9", status=status, incident_id=incident, alert_id=alert,
    )  # fmt: skip


async def _ids(model: Any) -> set[str]:
    async with session_scope() as s:
        return set((await s.execute(select(model.id))).scalars())


async def _seed_protection_scenario() -> None:
    """Old data, most of it expired, some of it needed by open work."""
    events = [
        _event("plain-old", OLD),
        _event("open-incident", OLD),
        _event("investigating", OLD),
        _event("proposed-action", OLD),
        _event("active-action", OLD),
        _event("trip", OLD),
        _event("resolved-incident", OLD),
        _event("rejected-action", OLD),
        _event("recent", timedelta(days=1)),
    ]
    async with session_scope() as s:
        await store_events(s, events, slim=False)
        s.add_all(
            [
                _incident("inc-open", "open"),
                _incident("inc-investigating", "investigating"),
                _incident("inc-resolved", "resolved"),
                _incident("inc-with-action", "resolved"),
                _alert("al-open", evidence=["ev-open-incident"], incident="inc-open"),
                _alert("al-investigating", evidence=["ev-investigating"], incident="inc-investigating"),
                _alert("al-resolved", evidence=["ev-resolved-incident"], incident="inc-resolved"),
                _alert("al-plain", evidence=["ev-plain-old"]),
                _alert("al-proposed", evidence=["ev-proposed-action"]),
                _alert("al-active", evidence=["ev-active-action"]),
                _alert("al-rejected", evidence=["ev-rejected-action"]),
                _alert("al-trip", evidence=["ev-trip"], detector="deception.trip"),
                _alert("al-deception-unrelated", evidence=["ev-plain-old"], detector="deception.trip"),
                _action("act-proposed", "proposed", alert="al-proposed"),
                _action("act-active", "active", alert="al-active"),
                _action("act-rejected", "rejected", alert="al-rejected"),
                _action("act-incident", "approved", incident="inc-with-action"),
                DeceptionTripRow(
                    id="trip-1", timestamp=utcnow() - OLD, asset_id="a", asset_kind="honeytoken",
                    event_id="ev-trip", source_ip="203.0.113.9", trip_type="honeytoken", detail={},
                ),
                ActorSessionRow(
                    id="sess-open", source_ip="203.0.113.9", client_fingerprint="f", first_seen=utcnow() - OLD,
                    last_seen=utcnow() - OLD, incident_id="inc-open",
                ),
                ActorSessionRow(
                    id="sess-old", source_ip="203.0.113.9", client_fingerprint="f", first_seen=utcnow() - OLD,
                    last_seen=utcnow() - OLD,
                ),
                _llm("llm-old", OLD),
                _llm("llm-open-incident", OLD, {"incident_id": "inc-open"}),
                _llm("llm-open-alert", OLD, {"alert_id": "al-open"}),
                _llm("llm-proposed", OLD, {"alert_id": "al-proposed"}),
                _llm("llm-recent", timedelta(days=1)),
            ]
        )  # fmt: skip


async def test_protected_set_survives_a_purge_of_everything_else() -> None:
    await _seed_protection_scenario()
    report = await run_purge(time_limit=None)
    assert not report.dry_run and report.total() > 0

    kept_events = await _ids(EventRow)
    assert kept_events == {
        "ev-open-incident",  # evidence of an alert of an open incident
        "ev-investigating",
        "ev-proposed-action",  # alert named by a proposed action
        "ev-active-action",
        "ev-trip",  # a deception trip refers to it
        "ev-recent",
    }
    kept_alerts = await _ids(AlertRow)
    assert kept_alerts == {"al-open", "al-investigating", "al-proposed", "al-active", "al-trip"}
    # incidents: open ones and the one a live action points at stay; the resolved one without work goes
    assert await _ids(IncidentRow) == {"inc-open", "inc-investigating", "inc-with-action"}
    assert await _ids(ActorSessionRow) == {"sess-open"}
    assert await _ids(DeceptionTripRow) == {"trip-1"}  # trips are kept unless deception_trips_days is set
    assert await _ids(ResponseActionRow) == {"act-proposed", "act-active", "act-rejected", "act-incident"}
    assert await _ids(LLMCallRow) == {"llm-open-incident", "llm-open-alert", "llm-proposed", "llm-recent"}
    async with session_scope() as s:
        row = await s.get(LLMCallRow, "llm-recent")
        assert row is not None and row.request_redacted  # young: body untouched


async def test_a_closed_incident_is_removed_and_loose_ends_are_cleared() -> None:
    """An incident past its retention is deleted; alerts / sessions that stay do not point at it any more."""
    async with session_scope() as s:
        s.add_all(
            [
                _incident("inc-old", "resolved", age=timedelta(days=200)),
                _alert("al-young", evidence=[], incident="inc-old", age=timedelta(days=1)),
            ]
        )
    await run_purge(time_limit=None)
    assert await _ids(IncidentRow) == set()
    async with session_scope() as s:
        row = await s.get(AlertRow, "al-young")
        assert row is not None and row.incident_id is None


async def test_audit_log_is_never_deleted_by_default_not_even_under_pressure() -> None:
    async with session_scope() as s:
        s.add_all(
            AuditRow(id=f"au-{i}", created_at=utcnow() - timedelta(days=3000 + i), actor="x", action="y")
            for i in range(3)
        )
    await run_purge(time_limit=None)
    await run_purge(time_limit=None, force_pressure=True)
    assert await _ids(AuditRow) >= {"au-0", "au-1", "au-2"}


async def test_audit_days_is_an_explicit_opt_in(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_RETENTION__AUDIT_DAYS", "30")
    reset_settings_cache()
    async with session_scope() as s:
        s.add(AuditRow(id="au-old", created_at=utcnow() - timedelta(days=100), actor="x", action="y"))
        s.add(AuditRow(id="au-new", created_at=utcnow() - timedelta(days=1), actor="x", action="y"))
    await run_purge(time_limit=None)
    assert "au-old" not in await _ids(AuditRow) and "au-new" in await _ids(AuditRow)


def _access(rid: str, days: int) -> AccessLogRow:
    t = utcnow() - timedelta(days=days)
    return AccessLogRow(id=rid, created_at=t, last_at=t, actor="a", route="events.list", hits=1, items=1)


async def test_access_log_is_kept_by_default_even_under_pressure() -> None:
    """#235: the read-access log is an audit record; the default (0 days) never deletes it."""
    async with session_scope() as s:
        s.add_all([_access("ac-old", 3000), _access("ac-new", 1)])
    await run_purge(time_limit=None)
    await run_purge(time_limit=None, force_pressure=True)
    assert await _ids(AccessLogRow) == {"ac-old", "ac-new"}


async def test_access_log_days_is_an_explicit_opt_in(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TOKIWA_RETENTION__ACCESS_LOG_DAYS", "30")
    reset_settings_cache()
    async with session_scope() as s:
        s.add_all([_access("ac-old", 100), _access("ac-new", 1)])
    dry = await run_purge(time_limit=None, dry_run=True)
    assert any(st.name == "access_log" and st.would == 1 for st in dry.steps)
    assert await _ids(AccessLogRow) == {"ac-old", "ac-new"}  # a dry run changes nothing
    await run_purge(time_limit=None)
    assert await _ids(AccessLogRow) == {"ac-new"}


async def test_event_age_needs_both_timestamp_and_ingest_time() -> None:
    """A backlog a sensor re-sends after an outage has old event times but is new data."""
    async with session_scope() as s:
        await store_events(
            s,
            [_event("backlog", OLD, ingested_ago=timedelta(minutes=1)), _event("really-old", OLD)],
            slim=False,
        )
    await run_purge(time_limit=None)
    assert await _ids(EventRow) == {"ev-backlog"}


async def test_dry_run_changes_nothing_and_predicts_the_real_run() -> None:
    await _seed_protection_scenario()
    before = {m: await _ids(m) for m in (EventRow, AlertRow, LLMCallRow, IncidentRow)}
    dry = await run_purge(dry_run=True, time_limit=None)
    assert dry.dry_run and dry.total() > 0
    assert {m: await _ids(m) for m in (EventRow, AlertRow, LLMCallRow, IncidentRow)} == before
    async with session_scope() as s:
        assert (
            await s.execute(select(func.count()).select_from(AuditRow))
        ).scalar_one() == 0  # nothing audited
    real = await run_purge(time_limit=None)
    assert real.counts() == dry.counts()
    async with session_scope() as s:
        audit = (
            (await s.execute(select(AuditRow).where(AuditRow.action == "retention.purge"))).scalars().all()
        )
    assert len(audit) == 1 and audit[0].actor == "retention" and audit[0].details["counts"] == real.counts()


async def test_llm_bodies_are_blanked_before_the_rows_go() -> None:
    async with session_scope() as s:
        s.add_all(
            [
                _llm("llm-8d", timedelta(days=8)),
                _llm("llm-3d", timedelta(days=3)),
                _llm("llm-100d", timedelta(days=100)),
            ]
        )
    await run_purge(time_limit=None)
    async with session_scope() as s:
        old = await s.get(LLMCallRow, "llm-8d")
        young = await s.get(LLMCallRow, "llm-3d")
        assert old is not None and old.request_redacted is None and old.response_text is None
        assert old.cost_usd == 0.0 and old.purpose == "triage"  # the usage row stays
        assert young is not None and young.request_redacted
        assert await s.get(LLMCallRow, "llm-100d") is None


async def test_event_bodies_are_scrubbed_with_a_cursor(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TOKIWA_RETENTION__EVENTS_BODY_DAYS", "5")
    reset_settings_cache()
    async with session_scope() as s:
        await store_events(
            s,
            [_event("a", MID, body="secret=1"), _event("b", timedelta(days=1), body="secret=2")],
            slim=False,
        )
    r = await run_purge(time_limit=None)
    assert {x.name: x.would for x in r.steps}["events.bodies"] == 1
    async with session_scope() as s:
        a = await s.get(EventRow, "ev-a")
        b = await s.get(EventRow, "ev-b")
        assert a is not None and "request_body" not in a.data["http"] and "raw" not in a.data
        assert "body_scrubbed" in a.tags and a.data["http"]["path"] == "/x"
        assert b is not None and b.data["http"]["request_body"] == "secret=2"
    again = await run_purge(time_limit=None)  # the cursor is past ev-a: it is not looked at again
    assert {x.name: x.would for x in again.steps}["events.bodies"] == 0


async def test_scrub_skips_protected_events(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_RETENTION__EVENTS_BODY_DAYS", "5")
    reset_settings_cache()
    async with session_scope() as s:
        await store_events(s, [_event("held", MID, body="evidence")], slim=False)
        s.add_all(
            [_incident("inc", "open", MID), _alert("al", evidence=["ev-held"], incident="inc", age=MID)]
        )
    await run_purge(time_limit=None)
    async with session_scope() as s:
        row = await s.get(EventRow, "ev-held")
        assert row is not None and row.data["http"]["request_body"] == "evidence"


async def test_pressure_uses_the_shorter_retention_but_keeps_the_protected_set() -> None:
    async with session_scope() as s:
        await store_events(
            s, [_event("ten-days", MID), _event("held", MID), _event("young", timedelta(days=1))], slim=False
        )
        s.add_all(
            [_incident("inc", "open", MID), _alert("al", evidence=["ev-held"], incident="inc", age=MID)]
        )
    normal = await run_purge(dry_run=True, time_limit=None)
    assert not normal.pressure and "events" not in normal.counts()
    pressed = await run_purge(time_limit=None, force_pressure=True)
    assert pressed.pressure
    assert await _ids(EventRow) == {"ev-held", "ev-young"}
    assert await _ids(AlertRow) == {"al"}


async def test_pressure_follows_the_measured_free_space(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Usage:
        total, used, free = 100, 96, 4

    monkeypatch.setattr("tokiwa.retention.capacity.shutil.disk_usage", lambda _p: Usage)
    state = await capacity.refresh_full()
    assert state.pressure and state.degraded  # 4% free: below both 10% and 5%
    assert (await run_purge(dry_run=True, time_limit=None)).pressure


async def test_retention_zero_means_keep() -> None:
    async with session_scope() as s:
        await store_events(s, [_event("old", OLD)], slim=False)
        s.add(_llm("llm", OLD))
    settings = Settings(retention={"events_days": 0, "llm_calls_days": 0, "llm_calls_body_days": 0})  # type: ignore[arg-type]
    report = await run_purge(time_limit=None, settings=settings)
    assert report.total() == 0 and await _ids(EventRow) == {"ev-old"}


async def test_first_purge_waits_for_the_start_delay_and_logs_the_plan(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with session_scope() as s:
        await store_events(s, [_event("old", OLD)], slim=False)
    monkeypatch.setattr(jobs, "_started", None)
    await jobs._remember_start()
    monkeypatch.setattr(jobs, "_plan_logged", False)
    with caplog.at_level(logging.INFO, logger="tokiwa.retention.jobs"):
        await jobs.purge_job()  # right after "start": plan only
        await jobs.purge_job()
    assert await _ids(EventRow) == {"ev-old"}  # nothing deleted yet
    plans = [r for r in caplog.records if "first purge will run" in r.getMessage()]
    assert len(plans) == 1 and plans[0].levelno == logging.WARNING and "events=1" in plans[0].getMessage()
    monkeypatch.setattr(jobs, "_started", time.monotonic() - 3 * 3600)  # three hours later
    await jobs.purge_job()
    assert await _ids(EventRow) == set()


async def test_disabled_retention_deletes_nothing(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with session_scope() as s:
        await store_events(s, [_event("old", OLD)], slim=False)
    monkeypatch.setenv("TOKIWA_RETENTION__ENABLED", "false")
    monkeypatch.setenv("TOKIWA_RETENTION__INITIAL_DELAY_MINUTES", "0")
    reset_settings_cache()
    await jobs.purge_job()
    assert await _ids(EventRow) == {"ev-old"}
