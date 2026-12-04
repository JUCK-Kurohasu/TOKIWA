"""Audit #201: many addresses of one IPv6 /64 within a window (net.prefix_rotation)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tokiwa.config import Settings, get_settings, reset_settings_cache
from tokiwa.detect.base import Detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.engine import DetectionEngine
from tokiwa.enrich.campaign import CampaignEnricher
from tokiwa.enrich.ip_prefix import IpPrefixEnricher
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

T0 = datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC)
PREFIX = "2001:db8:abc:1::/64"


@pytest.fixture
def ctx(settings: Settings) -> DetectionContext:
    return DetectionContext(settings)


@pytest.fixture
def det(settings: Settings) -> Detector:
    return DetectionEngine(settings).all_detectors()["net.prefix_rotation"]


def _v6(
    make: Callable[..., Event], n: int, *, step: float = 1.0, base: str = "2001:db8:abc:1::", **kw: Any
) -> list[Event]:
    return [make("/x", ip=f"{base}{i + 1:x}", ts=T0 + timedelta(seconds=i * step), **kw) for i in range(n)]


async def _run(det: Detector, ctx: DetectionContext, events: list[Event]) -> list[AlertDraft]:
    await IpPrefixEnricher().enrich(events)
    out: list[AlertDraft] = []
    for e in events:
        out += await det.process(e, ctx)
    return out


@pytest.fixture
def enforced(settings: Settings) -> None:
    """Observation mode off (decision 3B): the severities the detector had before the mode existed."""
    settings.detection.prefix_rotation_observe_only = False


@pytest.mark.usefixtures("enforced")
async def test_sixteen_addresses_in_a_64_raise_one_low_alert(
    det: Detector, ctx: DetectionContext, make_http_event: Callable[..., Event]
) -> None:
    events = _v6(make_http_event, 40)
    out = await _run(det, ctx, events)
    assert len(out) == 1  # once per prefix per window, not once per further address
    a = out[0]
    assert a.rule_id == "net.prefix_rotation" and a.severity == Severity.LOW
    assert a.fingerprint == f"net.prefix_rotation|{PREFIX}"
    assert a.entities["source_prefix"] == PREFIX
    assert a.source_ip == events[15].source_ip  # the address that crossed the threshold
    assert a.details["distinct_addresses"] == 16 and a.details["threshold"] == 16
    assert set(a.evidence_event_ids) <= {e.id for e in events[:16]} and len(a.evidence_event_ids) == 16


async def test_fifteen_addresses_or_repeats_of_a_few_do_not(
    det: Detector, ctx: DetectionContext, make_http_event: Callable[..., Event]
) -> None:
    assert await _run(det, ctx, _v6(make_http_event, 15)) == []
    # one device with three addresses, thousands of requests
    few = [
        make_http_event("/x", ip=f"2001:db8:abc:2::{i % 3 + 1:x}", ts=T0 + timedelta(seconds=i))
        for i in range(500)
    ]
    assert await _run(det, ctx, few) == []


async def test_the_window_slides(
    det: Detector, ctx: DetectionContext, make_http_event: Callable[..., Event]
) -> None:
    """16 addresses spread over an hour (one every 4 minutes) never reach 16 inside a 10-minute window."""
    slow = _v6(make_http_event, 16, step=240.0)
    assert await _run(det, ctx, slow) == []


async def test_not_for_ipv4_and_not_for_addresses_spread_over_many_prefixes(
    det: Detector, make_http_event: Callable[..., Event]
) -> None:
    # IPv4: many addresses in a /24 is normal (NAT, shared ranges)
    v4 = [make_http_event("/x", ip=f"198.51.100.{i}", ts=T0 + timedelta(seconds=i)) for i in range(1, 200)]
    assert await _run(det, DetectionContext(get_settings()), v4) == []
    # different /64s: no prefix has enough
    spread = [
        make_http_event("/x", ip=f"2001:db8:abc:{i:x}::1", ts=T0 + timedelta(seconds=i)) for i in range(1, 60)
    ]
    assert await _run(det, DetectionContext(get_settings()), spread) == []


@pytest.mark.usefixtures("enforced")
async def test_a_growing_burst_is_raised_from_low_to_medium_at_four_times_the_threshold(
    det: Detector, ctx: DetectionContext, make_http_event: Callable[..., Event]
) -> None:
    out = await _run(det, ctx, _v6(make_http_event, 100))
    assert [a.severity for a in out] == [Severity.LOW, Severity.MEDIUM]  # at the 16th and at the 64th address
    assert out[1].confidence == 0.7 and out[1].details["distinct_addresses"] == 64
    assert out[0].fingerprint == out[1].fingerprint  # the engine raises the severity of the same alert row
    for a in out:  # nothing of the observation mode leaks into the enforced alerts
        assert "severity_if_enforced" not in a.details and "observe_only" not in a.tags


# ------------------------------------------------------------------------------ observation mode (decision 3B)
async def test_observation_mode_is_the_default_and_every_alert_is_info(
    det: Detector, ctx: DetectionContext, settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    assert settings.detection.prefix_rotation_observe_only is True
    out = await _run(det, ctx, _v6(make_http_event, 100))
    # same two moments as when enforced (16th and 64th address), both INFO, each saying what it would have been
    assert [a.severity for a in out] == [Severity.INFO, Severity.INFO]
    assert [a.details["severity_if_enforced"] for a in out] == ["low", "medium"]
    assert [a.details["distinct_addresses"] for a in out] == [16, 64]
    assert all("observe_only" in a.tags and "address_rotation" in a.tags for a in out)
    # the second tier is a row of its own: merging INFO into INFO would keep the first row's details
    assert out[0].fingerprint == f"net.prefix_rotation|{PREFIX}"
    assert out[1].fingerprint == f"net.prefix_rotation|{PREFIX}|4x"


async def test_an_observed_alert_never_opens_an_incident_or_gets_a_proposal(
    det: Detector, ctx: DetectionContext, make_http_event: Callable[..., Event]
) -> None:
    from tokiwa.correlate.service import NEW_INCIDENT_MIN_SEVERITY

    out = await _run(det, ctx, _v6(make_http_event, 100))
    assert out and all(a.severity.rank < NEW_INCIDENT_MIN_SEVERITY.rank for a in out)


async def test_threshold_window_and_switch_come_from_the_settings(
    det: Detector, settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    s = settings.model_copy(deep=True)
    s.detection.prefix_rotation_min_addresses = 5
    s.detection.prefix_rotation_window_seconds = 30.0
    assert len(await _run(det, DetectionContext(s), _v6(make_http_event, 5, step=5.0))) == 1  # 20 s < 30 s
    assert await _run(det, DetectionContext(s), _v6(make_http_event, 5, step=10.0)) == []  # 40 s > 30 s
    s.detection.prefix_rotation_enabled = False
    assert await _run(det, DetectionContext(s), _v6(make_http_event, 30)) == []


async def test_a_prefix_sent_by_the_sensor_is_not_trusted(
    det: Detector, ctx: DetectionContext, make_http_event: Callable[..., Event]
) -> None:
    """The detector computes the prefix from the address; a forged ``ip_prefix`` (no enricher ran here) is ignored,
    both to hide a rotating /64 behind another prefix and to frame somebody else's."""
    events = _v6(make_http_event, 20)
    for i, e in enumerate(events):
        assert e.source
        e.source.ip_prefix = f"2001:db8:ffff:{i:x}::/64"  # a different forged prefix on every event
    out: list[AlertDraft] = []
    for e in events:
        out += await det.process(e, ctx)
    assert len(out) == 1 and out[0].entities["source_prefix"] == PREFIX
    assert out[0].fingerprint == f"net.prefix_rotation|{PREFIX}"
    # and the other way round: one forged prefix on addresses that are really in different /64s
    ctx2 = DetectionContext(get_settings())
    spread = [
        make_http_event("/x", ip=f"2001:db8:abc:{i:x}::1", ts=T0 + timedelta(seconds=i)) for i in range(1, 40)
    ]
    for e in spread:
        assert e.source
        e.source.ip_prefix = PREFIX
        assert await det.process(e, ctx2) == []


async def test_memory_is_bounded(
    det: Detector,
    ctx: DetectionContext,
    make_http_event: Callable[..., Event],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tokiwa.detect.detectors import net_prefix_rotation as mod

    monkeypatch.setattr(mod, "_MAX_PREFIXES", 50)
    monkeypatch.setattr(mod, "_MAX_ADDRESSES", 10)
    for i in range(200):  # 200 different /64s, one address each
        await det.process(make_http_event("/x", ip=f"2001:db8:{i:x}::1", ts=T0), ctx)
    table = ctx.state.get("net.prefix_rotation", "table")
    assert len(table.prefixes) == 50
    for i in range(100):  # one /64 with 100 addresses, a threshold above the cap: never alerts, never grows
        await det.process(make_http_event("/x", ip=f"2001:db8:aaaa::{i + 1:x}", ts=T0), ctx)
    assert len(table.get("2001:db8:aaaa::/64").seen) == 10


async def test_it_is_registered_and_runs_in_the_engine(settings: Settings) -> None:
    engine = DetectionEngine(settings)
    assert "net.prefix_rotation" in engine.all_detectors()


# ------------------------------------------------------------------------------ what triage does with it
@pytest.mark.usefixtures("db")
async def test_the_prefix_proposal_is_one_and_waits_for_a_person_even_with_auto_approve_on(
    det: Detector, make_http_event: Callable[..., Event], monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    from tokiwa.respond import service as respond_service
    from tokiwa.schemas.response import ActionStatus
    from tokiwa.schemas.triage import RecommendedAction, TriageRecord, TriageResult
    from tokiwa.triage.evidence import TriageContext
    from tokiwa.triage.service import TriageService

    monkeypatch.setenv("TOKIWA_RESPONSE__AUTO_APPROVE_ENABLED", "true")
    monkeypatch.setenv("TOKIWA_RESPONSE__AUTO_APPROVE_ACTIONS", '["block_ip","rate_limit"]')
    reset_settings_cache()
    ctx = DetectionContext(get_settings())
    events = _v6(make_http_event, 20)
    await IpPrefixEnricher().enrich(events)
    await CampaignEnricher().enrich(events)
    drafts: list[AlertDraft] = []
    for e in events:
        drafts += await det.process(e, ctx)
    (draft,) = drafts
    evidence = [e for e in events if e.id in draft.evidence_event_ids]
    tctx = TriageContext(evidence_ids=[e.id for e in evidence], events=evidence)
    # the model (or the rules) recommends blocking the address the alert names
    assert draft.source_ip is not None
    result = TriageResult(
        severity="medium",
        category="anomaly",
        confidence=0.6,
        actor_type="automated_scanner",
        ai_agent_likelihood=0.1,
        attack_stage="reconnaissance",
        summary="s",
        rationale="r",
        evidence_ids=tctx.evidence_ids,
        recommended_actions=[
            RecommendedAction(action_type="block_ip", target=draft.source_ip, reason="rotation")
        ],
    )
    record = TriageRecord(result=result, tier="rules", prompt_version="rules/v1")
    await TriageService()._propose_actions(record, tctx, alert_id=None, incident_id="inc-rot")

    page = await respond_service.list_actions(incident_id="inc-rot")
    assert [a.target for a in page.items] == [PREFIX]  # one proposal for the whole /64, not one per address
    assert [a.status for a in page.items] == [ActionStatus.PROPOSED]  # never approved by policy


def test_rule_triage_at_this_severity_proposes_nothing() -> None:
    """The conservative rule fallback only recommends actions from HIGH up; this detector tops out at MEDIUM."""
    from tokiwa.schemas.triage import ActorType
    from tokiwa.triage.evidence import TriageSubject
    from tokiwa.triage.fallback import _recommend

    for sev in (Severity.LOW, Severity.MEDIUM):
        subject = TriageSubject(
            kind="alert",
            id="a1",
            title="t",
            severity=sev,
            confidence=0.7,
            category="anomaly",
            rule_ids=["net.prefix_rotation"],
            source_ips=["2001:db8:abc:1::5"],
        )
        assert _recommend(subject, ActorType.AUTOMATED_SCANNER, ["2001:db8:abc:1::5"], "en") == []
