"""Audit #198: a maximum merge period, and an optional split of web alerts by the worst signature.

The sliding window (``detection.dedup_window_seconds``) keeps one alert growing for as long as hits keep arriving.
``detection.dedup_max_merge_seconds`` ends that after a period counted from ``first_seen`` (default one day since
decision 7a of the PR #243 review; 0 = never, the behaviour before); ``detection.web.fingerprint_split`` puts the
worst hit's severity or signature into the default fingerprint (default ``none``: unchanged, decision 7b).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

import pytest
from sqlalchemy import select

from tokiwa.config import Settings
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.detect.engine import DetectionEngine
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.events import Event
from tokiwa.util import utcnow

pytestmark = pytest.mark.usefixtures("db")

FP = "web.sqli|203.0.113.10|/items"
CAMPAIGN_FP = "web.sqli|campaign:c-abc123|/items"


def _draft(severity: str, fingerprint: str = FP, title: str = "hit") -> AlertDraft:
    return AlertDraft(
        rule_id="web.sqli",
        title=title,
        description=title,
        severity=severity,
        confidence=0.7,
        category=AlertCategory.EXPLOIT_ATTEMPT,
        source_ip="203.0.113.10",
        entities={"path": "/items"},
        evidence_event_ids=["e1"],
        tags=["web"],
        fingerprint=fingerprint,
        details={"signatures": ["sqli.probe"]},
    )


async def _persist(engine: DetectionEngine, *drafts: AlertDraft):  # type: ignore[no-untyped-def]
    async with session_scope() as s:
        return await engine.persist(s, list(drafts))


async def _age(alert_id: str, *, first_seen_ago: timedelta) -> None:
    """Pretend the alert was first seen ``first_seen_ago`` ago while hits kept arriving (last_seen = now)."""
    async with session_scope() as s:
        row = await s.get(AlertRow, alert_id)
        assert row is not None
        row.first_seen = utcnow() - first_seen_ago


async def _rows() -> list[AlertRow]:
    async with session_scope() as s:
        return list((await s.execute(select(AlertRow).order_by(AlertRow.created_at))).scalars())


def _engine(settings: Settings, **detection: object) -> DetectionEngine:
    for key, value in detection.items():
        setattr(settings.detection, key, value)
    return DetectionEngine(settings)


async def test_default_is_one_day_and_zero_means_no_limit(settings: Settings) -> None:
    """Decision 7a: a fingerprint that keeps hitting opens a new alert after a day (linked to the old one)."""
    assert settings.detection.dedup_max_merge_seconds == 86_400
    assert settings.detection.web.fingerprint_split == "none"  # decision 7b: unchanged
    engine = _engine(settings)
    (created, _, _) = await _persist(engine, _draft("medium"))
    await _age(created[0].id, first_seen_ago=timedelta(hours=23))
    c1, u1, _ = await _persist(engine, _draft("medium"))
    assert c1 == [] and [a.id for a in u1] == [created[0].id]  # inside the day: merged
    await _age(created[0].id, first_seen_ago=timedelta(hours=25))
    c2, u2, _ = await _persist(engine, _draft("medium"))
    assert len(c2) == 1 and u2 == [] and c2[0].details["continues_alert"] == created[0].id


async def test_zero_keeps_merging_forever(settings: Settings) -> None:
    engine = _engine(settings, dedup_max_merge_seconds=0)
    (created, _, _) = await _persist(engine, _draft("medium"))
    await _age(created[0].id, first_seen_ago=timedelta(days=30))
    c2, u2, _ = await _persist(engine, _draft("medium"))
    assert c2 == [] and [a.id for a in u2] == [created[0].id]
    rows = await _rows()
    assert len(rows) == 1 and rows[0].count == 2


@pytest.mark.parametrize("fingerprint", [FP, CAMPAIGN_FP])
async def test_max_merge_period_opens_a_new_alert(settings: Settings, fingerprint: str) -> None:
    """Also for a campaign-keyed fingerprint (ADR-0008 C): the key does not matter, only first_seen."""
    engine = _engine(settings, dedup_max_merge_seconds=3600)
    (created, _, _) = await _persist(engine, _draft("medium", fingerprint))
    first_id = created[0].id

    # Inside the period: merged, as before.
    c, u, _ = await _persist(engine, _draft("medium", fingerprint))
    assert c == [] and [a.id for a in u] == [first_id]

    # Past the period, although the sliding window is still open (the last hit was just now): a new alert.
    await _age(first_id, first_seen_ago=timedelta(hours=2))
    c, u, escalated = await _persist(engine, _draft("medium", fingerprint))
    assert len(c) == 1 and u == [] and escalated == set()
    assert c[0].id != first_id and c[0].count == 1
    assert c[0].details["continues_alert"] == first_id
    # ... which takes the following hits.
    new_id = c[0].id
    c, u, _ = await _persist(engine, _draft("medium", fingerprint))
    assert c == [] and [a.id for a in u] == [new_id]
    rows = await _rows()
    assert [r.count for r in rows] == [
        2,
        2,
    ]  # the old alert keeps what it had; the new one counts from its start
    assert rows[0].fingerprint == rows[1].fingerprint == fingerprint


async def test_higher_severity_after_the_period_is_a_new_alert_not_an_escalation(settings: Settings) -> None:
    """``alert.escalated`` is for a merge inside the period; after it the exploit is a fresh ``alert.created``."""
    engine = _engine(settings, dedup_max_merge_seconds=3600)
    (created, _, _) = await _persist(engine, _draft("low", title="probe"))
    # Inside the period: the old behaviour (#74).
    _, u, escalated = await _persist(engine, _draft("high", title="exploit"))
    assert escalated == {created[0].id} and [a.id for a in u] == [created[0].id]
    # A second alert, past the period.
    await _age(created[0].id, first_seen_ago=timedelta(hours=3))
    c, u, escalated = await _persist(engine, _draft("critical", title="worse"))
    assert len(c) == 1 and u == [] and escalated == set()
    assert c[0].severity == "critical"


async def test_expired_alert_with_a_closed_status_is_not_linked(settings: Settings) -> None:
    engine = _engine(settings, dedup_max_merge_seconds=3600)
    (created, _, _) = await _persist(engine, _draft("medium"))
    await _age(created[0].id, first_seen_ago=timedelta(hours=2))
    async with session_scope() as s:
        row = await s.get(AlertRow, created[0].id)
        assert row is not None
        row.status = "resolved"
    c, _, _ = await _persist(engine, _draft("medium"))
    assert len(c) == 1 and "continues_alert" not in c[0].details


# --- fingerprint_split ----------------------------------------------------------------------------------------


async def _sqli_drafts(settings: Settings, events: list[Event]) -> dict[str, AlertDraft]:
    drafts = await DetectionEngine(settings).run(events)
    return {d.rule_id + "#" + str(i): d for i, d in enumerate(drafts) if d.rule_id == "web.sqli"}


async def test_fingerprint_split_modes(settings: Settings, make_http_event: Callable[..., Event]) -> None:
    probe = make_http_event("/items/42", query="id=1%20ORDER%20BY%203--")
    exploit = make_http_event("/items/42", query="id=1%20UNION%20SELECT%20username,password%20FROM%20users--")

    async def fingerprints(mode: str) -> list[str]:
        s = settings.model_copy(deep=True)
        s.detection.web.fingerprint_split = mode  # type: ignore[assignment]
        found = await _sqli_drafts(s, [probe, exploit])
        return [d.fingerprint or "" for d in found.values()]

    none = await fingerprints("none")
    assert len(none) == 2 and none[0] == none[1] and none[0].endswith("|/items/{n}")  # unchanged: one alert
    by_severity = await fingerprints("severity")
    by_signature = await fingerprints("signature")
    assert by_severity[0] != by_severity[1] and by_severity[0].rsplit("|", 1)[1] in {"low", "medium", "high"}
    assert by_signature[0] != by_signature[1] and "sqli." in by_signature[0].rsplit("|", 1)[1]
    assert by_signature[1].startswith(none[0] + "|")


async def test_split_makes_probe_and_exploit_separate_alerts_without_escalation(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    probe = make_http_event("/items/42", query="id=1%20ORDER%20BY%203--")
    exploit = make_http_event("/items/42", query="id=1%20UNION%20SELECT%20username,password%20FROM%20users--")
    outcomes: dict[str, tuple[int, int, int]] = {}
    for mode in ("none", "signature"):
        await _wipe_alerts()
        s = settings.model_copy(deep=True)
        s.detection.web.fingerprint_split = mode  # type: ignore[assignment]
        engine = DetectionEngine(s)
        total_created = total_escalated = 0
        for ev in (probe, exploit):
            drafts = [d for d in await engine.run([ev]) if d.rule_id == "web.sqli"]
            c, _, esc = await _persist(engine, *drafts)
            total_created += len(c)
            total_escalated += len(esc)
        outcomes[mode] = (total_created, total_escalated, len(await _rows()))
    assert outcomes["none"] == (1, 1, 1)  # one alert, re-triaged when its severity went up (#74)
    assert outcomes["signature"] == (2, 0, 2)  # two alerts, each triaged and notified once


async def _wipe_alerts() -> None:
    async with session_scope() as s:
        for row in (await s.execute(select(AlertRow))).scalars():
            await s.delete(row)


async def test_split_suffix_survives_a_long_key(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    settings.detection.web.fingerprint_split = "signature"
    ev = make_http_event(
        "/" + "a" * 40 + "/" + "b" * 40 + "/" + "c" * 40, query="id=1%20UNION%20SELECT%201,2--"
    )
    ev.campaign_id = "c-" + "f" * 60
    found = await _sqli_drafts(settings, [ev])
    (draft,) = found.values()
    assert draft.fingerprint is not None and len(draft.fingerprint) <= 128
