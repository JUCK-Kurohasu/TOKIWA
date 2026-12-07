"""``system.sensor_silent``: which tokens are silent, one alert per silence, no response proposal (audit #79)."""

from __future__ import annotations

import asyncio
from datetime import timedelta

from sqlalchemy import func, select

from tokiwa.config import SelfMonitorSettings
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.gate_status import GatePollRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.session import session_scope
from tokiwa.schemas.alerts import AlertStatus
from tokiwa.selfmon import jobs
from tokiwa.selfmon.silence import SensorToken, find_silent
from tokiwa.util import new_id, utcnow

from .conftest import alerts, make_token, set_token


def _tok(
    name: str,
    minutes_ago: float,
    *,
    scopes: tuple[str, ...] = ("ingest",),
    rotated_from: str | None = None,
    id: str | None = None,
) -> SensorToken:
    return SensorToken(
        id=id or name,
        name=name,
        scopes=scopes,
        last_used=utcnow() - timedelta(minutes=minutes_ago),
        last_used_ip="10.0.0.5",
        rotated_from=rotated_from,
    )


def _find(tokens: list[SensorToken], gates: set[str] | None = None, **cfg: object) -> list[str]:
    settings = SelfMonitorSettings(**cfg)  # type: ignore[arg-type]
    return [t.name for t in find_silent(tokens, gates or set(), now=utcnow(), cfg=settings)]


def test_silent_means_used_before_and_not_for_silence_minutes_but_not_for_ever() -> None:
    tokens = [_tok("fresh", 2), _tok("silent", 30), _tok("gone", 60 * 30)]
    assert _find(tokens) == ["silent"]  # "gone" is past the 24 h horizon: a decommissioned sensor
    assert _find(tokens, silence_horizon_hours=0) == ["gone", "silent"]
    assert _find(tokens, silence_minutes=0) == []  # off
    assert _find(tokens, silence_minutes=45) == []


def test_excluded_by_name_pattern_or_id() -> None:
    tokens = [_tok("lab-agent-1", 30), _tok("web-agent", 30, id="tok_web"), _tok("db-agent", 30)]
    assert _find(tokens, silence_exclude=["lab-*", "tok_web"]) == ["db-agent"]


def test_old_half_of_a_rotation_is_not_silent_while_the_new_token_is_used() -> None:
    old = _tok("agent-1", 40, id="old")
    new = _tok("agent-1", 1, id="new", rotated_from="old")
    assert _find([old, new]) == []
    # the replacement is the quiet one while the old token is still in use (sensor not switched yet): not reported
    old_alive = _tok("agent-1", 1, id="old")
    new_quiet = _tok("agent-1", 40, id="new", rotated_from="old")
    assert _find([old_alive, new_quiet]) == []
    # both quiet: the sensor really is silent
    assert _find([_tok("a", 40, id="old"), _tok("a", 41, id="new", rotated_from="old")]) == ["a", "a"]


def test_a_polling_gate_is_left_to_sensor_gate_silent() -> None:
    tokens = [
        _tok("gate-1", 40, scopes=("ingest", "gate"), id="g1"),
        _tok("gate-2", 40, scopes=("gate",), id="g2"),
    ]
    assert _find(tokens, {"g1"}) == ["gate-2"]  # a gate token that never polled is still watched


async def test_job_raises_one_alert_per_silence_and_it_has_no_ip_and_no_proposal(db: None) -> None:
    tid, _ = await make_token("web-agent", minutes_ago=30)
    await make_token("fresh-agent", minutes_ago=1)
    await make_token("never-used")  # last_used None
    await make_token("read-only", ["read"], minutes_ago=30)  # not a sensor
    await make_token("revoked-one", minutes_ago=30, revoked=True)
    now = utcnow()

    assert await jobs.check_silence(now) == 1
    (alert,) = await alerts("system.sensor_silent")
    assert alert.source_ip is None and alert.evidence_event_ids == []
    assert alert.severity == "medium" and "web-agent" in alert.title
    assert alert.entities == {"token": "web-agent", "token_id": tid}
    assert "last_used_ip" in alert.details  # for spotting a stolen token, deliberately not an entity

    # the same silence again (next minute, a restart, another worker): nothing new, even after a human resolved it
    assert await jobs.check_silence(now + timedelta(minutes=1)) == 0
    async with session_scope() as s:
        row = await s.get(AlertRow, alert.id)
        assert row is not None
        row.status = AlertStatus.RESOLVED
    assert await jobs.check_silence(now + timedelta(minutes=2)) == 0
    assert len(await alerts("system.sensor_silent")) == 1

    # it comes back and falls silent again: a new silence, a new alert
    await set_token(tid, last_used=utcnow() - timedelta(minutes=20))
    assert await jobs.check_silence(utcnow()) == 1
    assert len(await alerts("system.sensor_silent")) == 2


async def test_two_workers_racing_for_one_silence_raise_one_alert(db: None) -> None:
    await make_token("web-agent", minutes_ago=30)
    results = await asyncio.gather(*(jobs.check_silence(utcnow()) for _ in range(4)))
    assert sum(results) == 1
    assert len(await alerts("system.sensor_silent")) == 1


async def test_the_alert_is_rule_triaged_and_proposes_nothing(db: None, mock_llm) -> None:  # type: ignore[no-untyped-def]
    from tokiwa.triage.service import get_triage_service

    await make_token("web-agent", minutes_ago=30)
    await jobs.check_silence(utcnow())
    (alert,) = await alerts("system.sensor_silent")
    done = await get_triage_service().triage_alert(alert.id, force=True)
    assert done is not None and done.triage is not None
    assert done.triage.tier == "rules"  # no evidence to cite -> no LLM call
    async with session_scope() as s:
        assert (await s.execute(select(func.count()).select_from(ResponseActionRow))).scalar_one() == 0


async def test_the_alert_is_published_like_any_other_so_it_gets_notified(db: None) -> None:
    from tokiwa.bus import bus

    seen: list[str] = []

    async def on_created(alert: object) -> None:
        seen.append(getattr(alert, "rule_id", ""))

    bus.subscribe("alert.created", on_created)
    await make_token("web-agent", minutes_ago=30)
    await jobs.check_silence(utcnow())
    await bus.drain()
    assert seen == ["system.sensor_silent"]


async def test_gate_with_poll_rows_is_not_reported_twice(db: None) -> None:
    tid, _ = await make_token("edge-gate", ["ingest", "gate"], minutes_ago=30)
    async with session_scope() as s:
        s.add(
            GatePollRow(
                id=new_id(),
                token_id=tid,
                token_name="edge-gate",
                source_ip="10.0.0.9",
                last_seen=utcnow() - timedelta(minutes=30),
                last_version="v1",
            )
        )
    assert await jobs.check_silence(utcnow()) == 0
