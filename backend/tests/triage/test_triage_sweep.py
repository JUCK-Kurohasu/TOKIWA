"""Audit #67: alerts left without a verdict (restart, crash mid-call, lost bus event) are picked up by a bounded,
most-severe-first sweep, without triaging anything twice."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.triage.service import sweep_untriaged, triage_backlog
from tokiwa.util import utcnow

pytestmark = pytest.mark.usefixtures("db")


async def _verdicts() -> dict[str, bool]:
    async with session_scope() as s:
        return {r.title: r.triage is not None for r in (await s.execute(select(AlertRow))).scalars()}


async def test_sweep_triages_leftovers_most_severe_first_and_bounded(
    add_alert, add_events, make_http_event, mock_llm
) -> None:  # type: ignore[no-untyped-def]
    old = utcnow() - timedelta(minutes=5)
    ev = await add_events(make_http_event("/x", query="id=1%20UNION%20SELECT%201"))
    await add_alert(title="low", severity="low", first_seen=old, evidence=ev)
    await add_alert(title="critical", severity="critical", first_seen=old, evidence=ev)
    await add_alert(title="high", severity="high", first_seen=old, evidence=ev)
    await add_alert(title="fresh", severity="critical", evidence=ev)  # the bus handler's, not the sweep's
    count, oldest = await triage_backlog()
    assert count == 4 and oldest is not None
    assert await sweep_untriaged(limit=2) == 2
    assert await _verdicts() == {"low": False, "critical": True, "high": True, "fresh": False}
    assert await sweep_untriaged(limit=10) == 1  # only "low" is left (fresh is too young)
    assert await sweep_untriaged(limit=10) == 0  # nothing is triaged twice
    llm_calls = len(mock_llm.calls)
    assert await sweep_untriaged(limit=10) == 0
    assert len(mock_llm.calls) == llm_calls


async def test_sweep_resumes_an_alert_stuck_in_triaging(
    add_alert, add_events, make_http_event, mock_llm
) -> None:  # type: ignore[no-untyped-def]
    ev = await add_events(make_http_event("/x", query="id=1%20UNION%20SELECT%201"))
    stuck = await add_alert(
        title="stuck",
        severity="high",
        status="triaging",
        first_seen=utcnow() - timedelta(hours=1),
        evidence=ev,
    )
    assert await sweep_untriaged(limit=5) == 1
    async with session_scope() as s:
        row = await s.get(AlertRow, stuck.id)
        assert row is not None and row.triage is not None and row.status == "triaged"


async def test_sweep_leaves_human_decisions_alone(add_alert, mock_llm) -> None:  # type: ignore[no-untyped-def]
    old = utcnow() - timedelta(minutes=5)
    await add_alert(title="fp", severity="critical", status="false_positive", first_seen=old)
    await add_alert(title="ack", severity="critical", status="acknowledged", first_seen=old)
    assert await sweep_untriaged(limit=10) == 0


async def test_sweep_ignores_leftovers_older_than_a_day(add_alert, mock_llm) -> None:  # type: ignore[no-untyped-def]
    """A backlog of days (auto_triage was off, pre-upgrade) is not fed to the LLM at once (#61 failure mode)."""
    await add_alert(title="ancient", severity="critical", first_seen=utcnow() - timedelta(days=3))
    assert await sweep_untriaged(limit=10) == 0
