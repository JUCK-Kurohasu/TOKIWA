"""Audit #74: a merged alert whose severity went up (probe -> exploit on the same route) is re-triaged and
re-notified; before, only the first draft counted and triage / notify / proposals never saw the escalation."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from tokiwa.bus import bus
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.triage.service import get_triage_service

pytestmark = pytest.mark.usefixtures("db")


def _draft(severity: str, title: str, evidence: list[str]) -> AlertDraft:
    return AlertDraft(
        rule_id="web.sqli",
        title=title,
        description=title,
        severity=severity,
        confidence=0.7,
        category=AlertCategory.EXPLOIT_ATTEMPT,
        source_ip="203.0.113.10",
        entities={"path": "/items"},
        evidence_event_ids=evidence,
        tags=["web"],
        fingerprint="web.sqli|203.0.113.10|/items",
        details={"signatures": ["sqli.probe"]},
    )


async def _persist(drafts: list[AlertDraft]):  # type: ignore[no-untyped-def]
    from tokiwa.detect.engine import get_detection_engine

    engine = get_detection_engine()
    async with session_scope() as s:
        return await engine.persist(s, drafts)


async def test_severity_increase_is_reported_and_described(add_events, make_http_event) -> None:  # type: ignore[no-untyped-def]
    ev = await add_events(make_http_event("/items", query="id=1'"))
    created, _, escalated = await _persist([_draft("low", "probe", ev)])
    _, _, escalated = await _persist([_draft("high", "UNION SELECT exploit", ev)])
    assert escalated == {created[0].id}
    async with session_scope() as s:
        row = await s.get(AlertRow, created[0].id)
        assert row is not None
        assert row.severity == "high" and row.title == "UNION SELECT exploit"
        assert row.details["escalated_from"] == "low"
        assert row.details["signatures"] == ["sqli.probe"]  # suppression input is not widened
    _, _, again = await _persist([_draft("medium", "another probe", ev)])
    assert again == set()  # not an increase


async def test_escalation_reruns_triage_but_never_over_a_human(add_events, make_http_event, mock_llm) -> None:  # type: ignore[no-untyped-def]
    ev = await add_events(make_http_event("/items", query="id=1%20UNION%20SELECT%201"))
    created, _, _ = await _persist([_draft("medium", "probe", ev)])
    svc = get_triage_service()
    await svc.handle_alert_created(created[0])
    async with session_scope() as s:
        first = (await s.get(AlertRow, created[0].id)).triage  # type: ignore[union-attr]
    assert first is not None
    _, updated, _ = await _persist([_draft("critical", "exploit", ev)])
    await svc.handle_alert_escalated(updated[0])
    async with session_scope() as s:
        row = await s.get(AlertRow, created[0].id)
        assert row is not None and row.status == "triaged"
        assert row.triage != first  # a new verdict for the escalated alert

    # A human marked it a false positive: a later escalation leaves it alone.
    async with session_scope() as s:
        row = await s.get(AlertRow, created[0].id)
        assert row is not None
        row.status = "false_positive"
    calls = len(mock_llm.calls)
    await svc.handle_alert_escalated(updated[0])
    async with session_scope() as s:
        assert (await s.get(AlertRow, created[0].id)).status == "false_positive"  # type: ignore[union-attr]
    assert len(mock_llm.calls) == calls


async def test_pipeline_publishes_alert_escalated(
    add_events, make_http_event, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    seen: list[str] = []
    real = bus.publish

    async def spy(topic, payload):  # type: ignore[no-untyped-def]
        seen.append(topic)
        await real(topic, payload)

    monkeypatch.setattr(bus, "publish", spy)
    from tokiwa.detect.engine import get_detection_engine

    ev = await add_events(make_http_event("/items"))
    c, u, e = await _persist([_draft("low", "probe", ev)])
    await get_detection_engine().publish(c, u, e)
    c, u, e = await _persist([_draft("high", "exploit", ev)])
    await get_detection_engine().publish(c, u, e)
    assert seen.count("alert.escalated") == 1
    async with session_scope() as s:
        assert len(list((await s.execute(select(AlertRow))).scalars())) == 1
