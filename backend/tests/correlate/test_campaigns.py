"""ADR-0008 C: an actor rotating addresses inside its prefix is one campaign (#73 #24).

Before, each rotated address opened its own alert, incident and block proposal: 6300 requests gave ~2100
proposals. Now web alerts dedupe per campaign, and triage proposes once for the prefix, which respond never
auto-approves (the prefix can contain uninvolved users).
"""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
from sqlalchemy import select

from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.enrich.campaign import CampaignEnricher, campaign_prefix
from tokiwa.schemas.events import Event


def _sqli_burst(make_http_event: Callable[..., Event], ips: list[str]) -> list[dict]:
    return [
        make_http_event("/items", query=f"id={i}%20UNION%20SELECT%20null,version()--", ip=ip).model_dump(
            mode="json"
        )
        for i, ip in enumerate(ips)
    ]


async def test_rotation_inside_a_24_is_one_alert(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], make_http_event: Callable[..., Event]
) -> None:
    ips = [f"198.51.100.{i}" for i in range(10, 30)]
    r = await client.post(
        "/api/v1/ingest/events", json={"events": _sqli_burst(make_http_event, ips)}, headers=ingest_headers
    )
    assert r.status_code == 200, r.text
    async with session_scope() as s:
        rows = (await s.execute(select(AlertRow).where(AlertRow.rule_id == "web.sqli"))).scalars().all()
    assert [(r.count) for r in rows] == [20]  # one alert, not 20


async def test_different_prefixes_are_different_campaigns(
    make_http_event: Callable[..., Event], settings
) -> None:  # type: ignore[no-untyped-def]
    enricher = CampaignEnricher()
    a, b, c = (
        make_http_event(ip="203.0.113.5"),
        make_http_event(ip="203.0.113.77"),
        make_http_event(ip="192.0.2.5"),
    )
    v6a, v6b = make_http_event(ip="2001:db8:1:2::1"), make_http_event(ip="2001:db8:1:2::ffff")
    await enricher.enrich([a, b, c, v6a, v6b])
    assert a.campaign_id == b.campaign_id != c.campaign_id
    assert v6a.campaign_id == v6b.campaign_id
    curl = make_http_event(ip="203.0.113.6", ua="curl/8.5.0")
    await enricher.enrich([curl])
    assert curl.campaign_id != a.campaign_id  # another kind of client in the same /24


async def test_sender_cannot_choose_its_campaign(make_http_event: Callable[..., Event], settings) -> None:  # type: ignore[no-untyped-def]
    forged = make_http_event(ip="203.0.113.5")
    forged.campaign_id = "victim-campaign"
    await CampaignEnricher().enrich([forged])
    assert forged.campaign_id != "victim-campaign"


def test_campaign_prefix() -> None:
    assert campaign_prefix("203.0.113.7", 24, 64) == "203.0.113.0/24"
    assert campaign_prefix("::ffff:203.0.113.7", 24, 64) == "203.0.113.0/24"
    assert campaign_prefix("2001:db8:1:2:3::9", 24, 64) == "2001:db8:1:2::/64"
    assert campaign_prefix("not-an-ip", 24, 64) is None


async def test_triage_proposes_the_prefix_once(
    monkeypatch: pytest.MonkeyPatch, make_http_event, settings
) -> None:  # type: ignore[no-untyped-def]
    """Five evidenced addresses of one campaign: block/rate_limit go to the /24 once; a lone address stays per-IP."""
    from tokiwa.respond import service as respond_service
    from tokiwa.schemas.triage import RecommendedAction, TriageRecord, TriageResult
    from tokiwa.triage.evidence import TriageContext
    from tokiwa.triage.service import TriageService

    events = [make_http_event("/x", ip=f"198.51.100.{i}") for i in range(10, 15)]
    lone = make_http_event("/x", ip="192.0.2.9")
    await CampaignEnricher().enrich([*events, lone])
    ctx = TriageContext(evidence_ids=[e.id for e in [*events, lone]], events=[*events, lone])
    acts = [
        RecommendedAction(action_type="block_ip", target=e.source_ip or "", reason="r") for e in events[:4]
    ]
    acts.append(RecommendedAction(action_type="block_ip", target="192.0.2.9", reason="r"))
    result = TriageResult(
        severity="high",
        category="sqli",
        confidence=0.9,
        actor_type="automated_scanner",
        ai_agent_likelihood=0.1,
        attack_stage="initial_access",
        summary="s",
        rationale="r",
        evidence_ids=ctx.evidence_ids,
        recommended_actions=acts,
    )
    record = TriageRecord(result=result, tier="rules", prompt_version="rules/v1")
    proposed: list[str] = []

    async def fake_propose(proposal):  # type: ignore[no-untyped-def]
        proposed.append(proposal.target)

    monkeypatch.setattr(respond_service, "propose_action", fake_propose)
    await TriageService()._propose_actions(record, ctx, alert_id=None, incident_id="inc-1")
    assert proposed == ["198.51.100.0/24", "192.0.2.9"]


@pytest.mark.usefixtures("db")
async def test_range_targets_are_never_auto_approved(monkeypatch: pytest.MonkeyPatch, settings) -> None:  # type: ignore[no-untyped-def]
    from tokiwa.config import reset_settings_cache
    from tokiwa.respond.service import propose_action
    from tokiwa.schemas.response import ActionProposal, ActionProposer, ActionStatus

    monkeypatch.setenv("TOKIWA_RESPONSE__AUTO_APPROVE_ENABLED", "true")
    monkeypatch.setenv("TOKIWA_RESPONSE__AUTO_APPROVE_ACTIONS", '["block_ip"]')
    reset_settings_cache()
    created = await propose_action(
        ActionProposal(
            action_type="block_ip",
            target="198.51.100.0/24",
            reason="campaign",
            proposed_by=ActionProposer.RULE,
        )
    )
    assert created is not None and created.status == ActionStatus.PROPOSED


async def test_campaign_id_survives_a_restart(make_http_event, settings) -> None:  # type: ignore[no-untyped-def]
    """Deterministic id: a new process (new enricher) puts the same actor in the same campaign, so dedupe holds."""
    first, later = make_http_event(ip="203.0.113.5"), make_http_event(ip="203.0.113.9")
    await CampaignEnricher().enrich([first])
    await CampaignEnricher().enrich([later])
    assert first.campaign_id == later.campaign_id and first.campaign_id
