"""ADR-0009 S2: carry-over of AI-related evidence across ended sessions (#219) and /64 detector state (#183 (3))."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta

import pytest

from tokiwa.aidetect.detectkit import event_actor_key, event_state_key, ipv6_scope
from tokiwa.aidetect.sessions import SessionTracker, set_current_tracker
from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.detectors.ai_adaptive_mutation import AdaptiveMutationDetector
from tokiwa.detect.detectors.ai_semantic_recon import SemanticReconDetector
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import ActorType
from tokiwa.schemas.events import Endpoint, Event

from . import synth


def _split(events: list[Event], n: int) -> tuple[list[Event], list[Event]]:
    return events[:n], events[n:]


def _shift(events: list[Event], seconds: float) -> list[Event]:
    return [e.model_copy(update={"timestamp": e.timestamp + timedelta(seconds=seconds)}) for e in events]


# ------------------------------------------------------------------------------------------------- carry-over


def test_idle_end_carries_evidence_to_the_next_session() -> None:
    """After a 40-minute silence (past the 30-minute timeout) the new session starts from the old one's evidence."""
    agent = synth.ai_agent(seed=3)
    first, rest = _split(agent, 12)  # recon (spec + JS), then the first routes
    tr = SessionTracker(idle_timeout_s=1800)
    tr.observe_batch(first)
    s1 = tr.get(first[0].session_id)
    assert s1 is not None and s1.features["spec_fetches"] >= 1
    gap = (first[-1].timestamp - rest[0].timestamp).total_seconds() + 2400.0
    later = _shift(rest, gap)
    tr.observe_batch(later)
    s2 = tr.get(later[0].session_id)
    assert s2 is not None and s2.id != s1.id
    assert tr.stats["carry_saved"] == 1 and tr.stats["carry_applied"] == 1
    assert s2.features["carried"]["spec_fetches"] == s1.features["spec_fetches"]
    assert s2.features["spec_fetches"] == s2.window_counts["spec_fetches"] + s1.window_counts["spec_fetches"]
    assert s2.features["carried"]["peak_score"] == s1.ai_score
    # no carry-over: the same split gives a lower attribution input (spec evidence missing in the second half)
    tr0 = SessionTracker(idle_timeout_s=1800, carry_ttl_s=0)
    tr0.observe_batch(first)
    later0 = _shift(rest, gap)
    tr0.observe_batch(later0)
    s0 = tr0.get(later0[0].session_id)
    assert s0 is not None and s0.features["spec_fetches"] == s0.window_counts["spec_fetches"]
    assert s2.features["spec_fetches"] > s0.features["spec_fetches"]
    assert s2.ai_score >= s0.ai_score


def test_carry_does_not_copy_the_verdict() -> None:
    """The score of the new session is recomputed from its own requests and the counters, never the old peak."""
    agent = synth.ai_agent(seed=3)
    tr = SessionTracker(idle_timeout_s=1800)
    tr.observe_batch(agent)
    old = tr.get(agent[0].session_id)
    assert old is not None and old.classification == ActorType.AI_AGENT and old.ai_score >= 0.7
    # the same client comes back after two hours with one harmless request
    later = synth.benign(seed=1, ip=agent[0].source_ip)[:1]
    headers = dict(agent[0].http.headers or {})  # type: ignore[union-attr]
    later = [
        later[0].model_copy(
            update={
                "timestamp": agent[-1].timestamp + timedelta(hours=2),
                "http": later[0].http.model_copy(
                    update={"headers": headers, "user_agent": headers.get("user-agent")}
                ),  # type: ignore[union-attr]
            }
        )
    ]
    tr.observe_batch(later)
    new = tr.get(later[0].session_id)
    assert new is not None and new.id != old.id and tr.stats["carry_applied"] == 1
    # the counters do not count for a session with fewer than CARRY_MIN_OWN_REQUESTS requests of its own
    assert new.classification != ActorType.AI_AGENT and new.ai_score < 0.7
    assert "carried" not in new.features and new.carry is not None and new.carry.peak_score == old.ai_score
    # with enough requests of its own the counters count, but the verdict is still recomputed (not the old peak)
    more = [
        later[0].model_copy(update={"timestamp": later[0].timestamp + timedelta(seconds=5 * k)})
        for k in range(1, 4)
    ]
    tr.observe_batch(more)
    assert new.features["carried"]["peak_score"] == old.ai_score and new.features["spec_fetches"] > 0


def test_eviction_carries_evidence_but_one_shot_clients_leave_nothing() -> None:
    from .test_ai_eviction import _flood

    agent = synth.ai_agent(seed=3)
    tr = SessionTracker(max_sessions=16, idle_timeout_s=1800)
    first, rest = _split(agent, 12)
    tr.observe_batch(first)
    s1 = tr.get(first[0].session_id)
    assert s1 is not None
    tr._finalize(s1)  # what eviction does (the weighted policy would rather evict others first)
    assert tr.stats["carry_saved"] == 1
    for k in range(0, 60, 20):  # a flood of one-request clients: evicted without leaving a summary
        tr.observe_batch(_flood(first[-1].timestamp, 20, start=k))
    assert len(tr._carry) == 1
    tr.observe_batch(rest)
    s2 = tr.get(rest[0].session_id)
    assert s2 is not None and s2.id != s1.id and s2.carry is not None and s2.carry.counts["spec_fetches"] >= 1


def test_carry_is_bounded_by_cap_ttl_and_counter_cap() -> None:
    tr = SessionTracker(max_sessions=64, max_carry=3, carry_ttl_s=3600, idle_timeout_s=60)
    for i in range(6):  # six distinct agents, each ends by idle expiry
        evs = synth.ai_agent(seed=i, ip=f"198.51.100.{20 + i}")[:12]
        tr.observe_batch(evs)
    tr.observe_batch(_shift(synth.benign(seed=1)[:1], 600))  # advances the clock; expire_idle ends the agents
    tr.expire_idle()
    assert len(tr._carry) <= 3
    # TTL in event time: two hours later everything is gone
    tr.observe_batch(_shift(synth.benign(seed=2, ip="203.0.113.77")[:1], 7200))
    tr.expire_idle()
    assert len(tr._carry) == 0


def test_carry_counters_are_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    from tokiwa.aidetect import sessions as sessions_mod

    monkeypatch.setattr(sessions_mod, "CARRY_COUNTER_CAP", 2)
    tr = SessionTracker(idle_timeout_s=60)
    last = []
    for round_ in range(4):  # the same agent comes back every ~66 minutes
        last = _shift(synth.ai_agent(seed=3)[:12], 4000.0 * round_)
        tr.observe_batch(last)
    s = tr.get(last[0].session_id)
    assert s is not None and s.carry is not None
    assert s.carry.sessions == 3 and 0 < max(s.carry.counts.values()) <= 2


def test_carry_off_with_zero_ttl() -> None:
    tr = SessionTracker(idle_timeout_s=60, carry_ttl_s=0)
    agent = synth.ai_agent(seed=3)
    tr.observe_batch(agent[:12])
    tr.observe_batch(_shift(agent[12:], 4000))
    assert tr.stats["carry_saved"] == 0 and tr.stats["carry_applied"] == 0 and not tr._carry


# ------------------------------------------------------------------------------- IPv6 /64 detector state


@pytest.fixture
def ctx(settings: Settings) -> Iterator[DetectionContext]:
    yield DetectionContext(settings)
    set_current_tracker(None)


async def _run(det: Detector, events: list[Event], ctx: DetectionContext) -> list[AlertDraft]:
    out: list[AlertDraft] = []
    for e in events:
        if det.accepts(e):
            out.extend(await det.process(e, ctx))
    return out


def _rotate(events: list[Event], address) -> list[Event]:  # type: ignore[no-untyped-def]
    return [e.model_copy(update={"source": Endpoint(ip=address(i))}) for i, e in enumerate(events)]


def test_ipv6_scope() -> None:
    assert ipv6_scope("2001:db8:0:5:aaaa:bbbb:cccc:dddd") == "2001:db8:0:5::/64"
    assert ipv6_scope("2001:db8:0:5::1") == ipv6_scope("2001:db8:0:5:ffff::2")
    assert ipv6_scope("2001:db8:0:6::1") != ipv6_scope("2001:db8:0:5::1")
    assert ipv6_scope("fe80::1%eth0") == "fe80::/64"
    for not_v6 in (None, "", "198.51.100.7", "::ffff:198.51.100.7", "garbage:xx"):
        assert ipv6_scope(not_v6) is None


def test_state_key_keeps_ipv4_on_the_session_key() -> None:
    e = synth.ai_agent(seed=1)[0]
    assert event_state_key(e) == event_actor_key(e)
    e6 = e.model_copy(update={"source": Endpoint(ip="2001:db8:0:5::9")})
    e6b = e.model_copy(update={"source": Endpoint(ip="2001:db8:0:5::a")})
    assert event_state_key(e6) == event_state_key(e6b) != event_actor_key(e6)
    assert event_state_key(e6).startswith("2001:db8:0:5::/64|")
    other_client = synth.benign(seed=1)[0].model_copy(update={"source": Endpoint(ip="2001:db8:0:5::9")})
    assert event_state_key(other_client) != event_state_key(e6)  # the fingerprint is part of the key


@pytest.mark.parametrize("det_cls", [SemanticReconDetector, AdaptiveMutationDetector])
async def test_rotating_inside_one_v6_prefix_keeps_the_state(
    ctx: DetectionContext, det_cls: type[Detector]
) -> None:
    agent = synth.ai_agent(seed=1)
    fixed = await _run(det_cls(), _rotate(agent, lambda i: "2001:db8:0:5::1"), ctx)
    assert fixed, "baseline: one address alerts"
    ctx.reset()
    rotating = await _run(det_cls(), _rotate(agent, lambda i: f"2001:db8:0:5::{i + 1:x}"), ctx)
    assert {a.fingerprint for a in rotating} and len(rotating) == len(fixed)


@pytest.mark.parametrize("det_cls", [SemanticReconDetector, AdaptiveMutationDetector])
async def test_rotation_across_v6_prefixes_or_ipv4_does_not_merge(
    ctx: DetectionContext, det_cls: type[Detector]
) -> None:
    agent = synth.ai_agent(seed=1)
    assert await _run(det_cls(), _rotate(agent, lambda i: f"2001:db8:0:{i + 1:x}::1"), ctx) == []
    ctx.reset()
    assert await _run(det_cls(), _rotate(agent, lambda i: f"198.51.100.{i % 250 + 1}"), ctx) == []


async def test_different_clients_in_one_v6_prefix_do_not_share_state(ctx: DetectionContext) -> None:
    """Spec fetched by one client, routes enumerated by another client of the same /64: no alert."""
    spec = synth.ai_agent(seed=1)[:5]  # robots / openapi / JS from the httpx client
    routes = [e for e in synth.ai_agent_stealth(seed=1) if "/api/v1" in (e.http.path or "")][:8]  # type: ignore[union-attr]
    mixed = _rotate(spec, lambda i: f"2001:db8:0:5::{i + 1:x}") + _rotate(
        routes, lambda i: f"2001:db8:0:5::{i + 100:x}"
    )
    assert await _run(SemanticReconDetector(), mixed, ctx) == []
