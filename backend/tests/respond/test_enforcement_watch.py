"""Audit #119 (c) / #145 (4): alerts when what the UI shows as "in force" is not enforced by a Gate."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.gate_status import GatePollRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.session import session_scope
from tokiwa.respond.enforcement import check_block_enforcement, check_gate_silence, enforcement_watch
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")


async def add_events(*events):  # type: ignore[no-untyped-def]
    from tokiwa.pipeline.store import store_events

    async with session_scope() as s:
        await store_events(s, list(events))


async def _block(target: str, executed_minutes_ago: float, action_type: str = "block_ip") -> str:
    now = utcnow()
    aid = new_id()
    async with session_scope() as s:
        s.add(
            ResponseActionRow(
                id=aid,
                created_at=now,
                updated_at=now,
                action_type=action_type,
                target=target,
                params={},
                reason="test",
                proposed_by="user",
                status="active",
                reversible=True,
                ttl_minutes=60,
                executed_at=now - timedelta(minutes=executed_minutes_ago),
                expires_at=now + timedelta(hours=1),
                result={},
            )
        )
    return aid


async def _poll(last_seen_minutes_ago: float) -> None:
    async with session_scope() as s:
        s.add(
            GatePollRow(
                id=new_id(),
                token_id="tok",
                token_name="edge-gate",
                source_ip="10.0.0.9",
                last_seen=utcnow() - timedelta(minutes=last_seen_minutes_ago),
                last_version="v1",
            )
        )


async def test_silent_gate_is_reported_high_while_blocks_are_active() -> None:
    await _poll(last_seen_minutes_ago=30)
    (draft,) = await check_gate_silence()
    assert draft.rule_id == "sensor.gate_silent" and draft.severity == "medium" and draft.source_ip is None
    await _block("198.51.100.7", executed_minutes_ago=5)
    (draft,) = await check_gate_silence()
    assert draft.severity == "high"


async def test_recently_polling_gate_is_quiet() -> None:
    await _poll(last_seen_minutes_ago=1)
    assert await check_gate_silence() == []


async def test_2xx_through_the_gate_after_the_grace_period_means_not_enforced(make_http_event) -> None:  # type: ignore[no-untyped-def]
    aid = await _block("198.51.100.0/24", executed_minutes_ago=10)
    now = utcnow()
    passed = make_http_event("/", ip="198.51.100.7", status=200, ts=now - timedelta(minutes=1))
    passed.dataset = "gate.http"
    blocked = make_http_event("/", ip="198.51.100.8", status=403, ts=now - timedelta(minutes=1))
    blocked.dataset = "gate.http"
    other_sensor = make_http_event("/", ip="198.51.100.9", status=200, ts=now - timedelta(minutes=1))
    other_sensor.dataset = "nginx.access"  # traffic that bypasses the Gate is not blocked by design
    outside = make_http_event("/", ip="203.0.113.5", status=200, ts=now - timedelta(minutes=1))
    outside.dataset = "gate.http"
    await add_events(passed, blocked, other_sensor, outside)
    (draft,) = await check_block_enforcement()
    assert draft.rule_id == "response.block_not_enforced" and draft.source_ip is None
    assert draft.evidence_event_ids == [passed.id]
    assert draft.entities["action_id"] == aid


async def test_requests_inside_the_grace_period_are_tolerated(make_http_event) -> None:  # type: ignore[no-untyped-def]
    await _block("198.51.100.7", executed_minutes_ago=0.5)  # the Gate picks it up on its next poll (#112)
    ev = make_http_event("/", ip="198.51.100.7", status=200, ts=utcnow())
    ev.dataset = "gate.http"
    await add_events(ev)
    assert await check_block_enforcement() == []


async def test_watch_persists_one_alert_per_problem() -> None:  # type: ignore[no-untyped-def]
    await _poll(last_seen_minutes_ago=30)
    await enforcement_watch()
    await enforcement_watch()
    async with session_scope() as s:
        rows = list(
            (await s.execute(select(AlertRow).where(AlertRow.rule_id == "sensor.gate_silent"))).scalars()
        )
    assert len(rows) == 1 and rows[0].count == 2
