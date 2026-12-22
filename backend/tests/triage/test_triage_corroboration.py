"""ADR-0012 S2: a ``block_ip`` proposal needs corroboration; ranges in ``no_proposal_cidrs`` get no proposals.

Corroboration is a deception trip (``deception.*`` alert / ``ai_canary`` tag), an actor verdict of automated_scanner /
ai_agent, or attack alerts on two or more distinct routes. Counts of alerts or rules never count (#154).
Proposals stay ``proposed``: nothing is approved or executed (FR-12; see also tests/respond/test_respond_safety.py).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, ClassVar

import pytest
from sqlalchemy import select

from tokiwa.config import Settings
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.session import session_scope
from tokiwa.llm import gateway as gw
from tokiwa.llm.mock import MockProvider
from tokiwa.respond import service as respond_service
from tokiwa.schemas.response import ActionProposal, ActionStatus
from tokiwa.schemas.triage import TriageResult
from tokiwa.triage.corroboration import (
    Corroboration,
    append_note,
    in_no_proposal_range,
    is_deception_alert,
    no_corroboration_note,
)
from tokiwa.triage.fallback import parse_untrusted_blocks
from tokiwa.triage.service import get_triage_service
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")

IP = "203.0.113.10"
AddAlert = Callable[..., Awaitable[Any]]


async def _extra_alert(
    *,
    rule_id: str = "web.sqli",
    path: str | None = "/a",
    source_ip: str = IP,
    severity: str = "high",
    tags: list[str] | None = None,
    details: dict[str, Any] | None = None,
    status: str = "new",
) -> None:
    """Another alert from the same source (no triage involved): what the corroboration check reads."""
    now = utcnow()
    async with session_scope() as s:
        s.add(
            AlertRow(
                id=new_id(),
                created_at=now,
                updated_at=now,
                first_seen=now,
                last_seen=now,
                count=1,
                fingerprint=f"{rule_id}|{source_ip}|{new_id()}",
                rule_id=rule_id,
                detector=rule_id,
                title="t",
                description="",
                severity=severity,
                confidence=0.8,
                category="exploit_attempt",
                mitre=[],
                source_ip=source_ip,
                entities={"path": path} if path else {},
                evidence_event_ids=[],
                tags=tags or [],
                details=details or {},
                status=status,
            )
        )


@pytest.fixture
def proposals(monkeypatch: pytest.MonkeyPatch) -> list[ActionProposal]:
    got: list[ActionProposal] = []

    async def fake_propose(p: ActionProposal) -> None:
        got.append(p)

    monkeypatch.setattr(respond_service, "propose_action", fake_propose)
    return got


async def _triage_critical(
    add_alert: AddAlert, add_events: Any, make_http_event: Any, *, path: str | None = "/api/posts", **kw: Any
) -> Any:
    events = [make_http_event(path or "/", ip=IP) for _ in range(2)]
    ids = await add_events(*events)
    alert = await add_alert(
        severity="critical",
        source_ip=IP,
        evidence=ids,
        entities={"path": path} if path else {},
        **kw,
    )
    await get_triage_service().triage_alert(alert.id)
    return alert


# ------------------------------------------------------------------ the decision itself


async def test_single_critical_alert_on_one_route_is_a_rate_limit(
    mock_llm: MockProvider, proposals: list[ActionProposal], add_alert, add_events, make_http_event
) -> None:
    alert = await _triage_critical(add_alert, add_events, make_http_event)
    assert [(p.action_type, p.target, p.proposed_by) for p in proposals] == [("rate_limit", IP, "rule")]
    assert "裏付けなし" in proposals[0].reason and "block_ip" in proposals[0].reason
    assert proposals[0].alert_id == alert.id


async def test_the_reason_is_in_english_when_the_output_language_is_english(
    settings: Settings, mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    settings.llm.output_language = "en"
    await _triage_critical(add_alert, add_events, make_http_event)
    assert proposals[0].action_type == "rate_limit"
    assert "no corroboration" in proposals[0].reason


async def test_many_alerts_and_rules_on_one_route_are_not_corroboration(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    """#154: 26 alerts from several rules on one free-text field must not unlock a block."""
    for i in range(26):
        await _extra_alert(rule_id=("web.sqli", "web.xss", "web.cmd_injection")[i % 3], path="/api/posts")
    await _triage_critical(add_alert, add_events, make_http_event, path="/api/posts")
    assert [p.action_type for p in proposals] == ["rate_limit"]


async def test_alerts_on_two_distinct_routes_corroborate(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    await _extra_alert(path="/admin/login")
    await _triage_critical(add_alert, add_events, make_http_event, path="/api/posts")
    assert [(p.action_type, p.proposed_by) for p in proposals] == [("block_ip", "rule")]


async def test_id_variants_of_one_route_are_one_route(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    await _extra_alert(path="/api/posts/12")
    await _extra_alert(path="/api/posts/99")
    await _triage_critical(add_alert, add_events, make_http_event, path="/api/posts/7")
    assert [p.action_type for p in proposals] == ["rate_limit"]


async def test_routes_of_another_source_do_not_count(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    await _extra_alert(path="/admin/login", source_ip="198.51.100.9")
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [p.action_type for p in proposals] == ["rate_limit"]


async def test_false_positive_and_info_alerts_do_not_count_as_a_second_route(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    await _extra_alert(path="/admin/login", status="false_positive")
    await _extra_alert(path="/other", severity="info", tags=["allowlisted"])
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [p.action_type for p in proposals] == ["rate_limit"]


async def test_a_deception_trip_corroborates(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    await _extra_alert(rule_id="deception.trip", path="/.env", severity="critical")
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [p.action_type for p in proposals] == ["block_ip"]


async def test_a_weak_deception_trip_does_not_corroborate(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    """A trip a third party can cause (link preview bot, cross-site) is not a basis for a block (deception_trip)."""
    await _extra_alert(
        rule_id="deception.trip", path="/.env", severity="medium", details={"provenance": "passive"}
    )
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [p.action_type for p in proposals] == ["rate_limit"]


async def test_the_canary_tag_on_the_subject_corroborates(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    await _triage_critical(add_alert, add_events, make_http_event, tags=["ai_canary"])
    assert [p.action_type for p in proposals] == ["block_ip"]


async def test_a_scanner_verdict_corroborates_an_llm_block(
    settings: Settings, mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    def verdict(actor: str) -> Callable[[str, str], dict[str, Any]]:
        def build(_system: str, user: str) -> dict[str, Any]:
            return TriageResult.model_validate(
                {
                    "severity": "critical",
                    "category": "sqli",
                    "confidence": 0.9,
                    "actor_type": actor,
                    "ai_agent_likelihood": 0.1,
                    "attack_stage": "initial_access",
                    "summary": "s",
                    "rationale": "r",
                    "evidence_ids": list(parse_untrusted_blocks(user)["evidence_ids"]),
                    "recommended_actions": [{"action_type": "block_ip", "target": IP, "reason": "attacker"}],
                }
            ).model_dump(mode="json")

        return build

    mock_llm._local["TriageResult"] = verdict("human")
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [p.action_type for p in proposals] == [
        "rate_limit"
    ]  # an LLM block with a "human" verdict: downgraded
    proposals.clear()
    mock_llm._local["TriageResult"] = verdict("automated_scanner")
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [p.action_type for p in proposals] == ["block_ip"]


class _LiveProvider(MockProvider):
    """Scripted, but reports a real provider name: its verdicts are LLM verdicts, not rule verdicts."""

    name: ClassVar[str] = "anthropic"


async def test_the_models_own_scanner_verdict_does_not_corroborate(
    settings: Settings, proposals, add_alert, add_events, make_http_event
) -> None:
    # The telemetry the model read is attacker-written (AGENTS.md section 2-1): a prompt injection must not be able to
    # corroborate a block by making the model answer "automated_scanner". Only the rule attribution counts.
    live = _LiveProvider()
    gw.set_gateway(gw.LLMGateway(provider=live, settings=settings))
    live._local["TriageResult"] = lambda _s, u: TriageResult.model_validate(
        {
            "severity": "critical",
            "category": "sqli",
            "confidence": 0.9,
            "actor_type": "automated_scanner",
            "ai_agent_likelihood": 0.9,
            "attack_stage": "initial_access",
            "summary": "s",
            "rationale": "r",
            "evidence_ids": list(parse_untrusted_blocks(u)["evidence_ids"]),
            "recommended_actions": [{"action_type": "block_ip", "target": IP, "reason": "attacker"}],
        }
    ).model_dump(mode="json")
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [(p.action_type, p.proposed_by) for p in proposals] == [("rate_limit", "llm")]


async def test_the_setting_off_restores_the_old_behaviour(
    settings: Settings, mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    settings.triage.block_requires_corroboration = False
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [p.action_type for p in proposals] == ["block_ip"]


async def test_downgrade_does_not_duplicate_an_existing_rate_limit(
    mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    mock_llm._local["TriageResult"] = lambda s, u: TriageResult.model_validate(
        {
            "severity": "critical",
            "category": "sqli",
            "confidence": 0.9,
            "actor_type": "human",
            "ai_agent_likelihood": 0.1,
            "attack_stage": "initial_access",
            "summary": "s",
            "rationale": "r",
            "evidence_ids": list(parse_untrusted_blocks(u)["evidence_ids"]),
            "recommended_actions": [
                {"action_type": "rate_limit", "target": IP, "reason": "limit"},
                {"action_type": "block_ip", "target": IP, "reason": "block"},
            ],
        }
    ).model_dump(mode="json")
    await _triage_critical(add_alert, add_events, make_http_event)
    assert [p.action_type for p in proposals] == ["rate_limit"]


# ------------------------------------------------------------------ no_proposal_cidrs


async def test_no_proposal_cidrs_records_the_alert_but_proposes_nothing(
    settings: Settings, mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    settings.triage.no_proposal_cidrs = ["203.0.113.0/24"]
    alert = await _triage_critical(add_alert, add_events, make_http_event, tags=["ai_canary"])
    assert proposals == []
    async with session_scope() as s:
        row = await s.get(AlertRow, alert.id)
        assert row is not None and row.status == "triaged" and row.triage is not None  # detected and recorded
        assert row.triage["result"]["recommended_actions"]  # the verdict still says what it would do


async def test_other_ranges_still_get_proposals(
    settings: Settings, mock_llm: MockProvider, proposals, add_alert, add_events, make_http_event
) -> None:
    settings.triage.no_proposal_cidrs = ["198.51.100.0/24"]
    await _triage_critical(add_alert, add_events, make_http_event, tags=["ai_canary"])
    assert [p.action_type for p in proposals] == ["block_ip"]


def test_no_proposal_cidrs_default_is_empty_and_validated() -> None:
    from tokiwa.config import TriageSettings

    assert TriageSettings().no_proposal_cidrs == []
    assert TriageSettings().block_requires_corroboration is True
    assert TriageSettings(no_proposal_cidrs=["10.0.0.7", " 192.0.2.0/24 "]).no_proposal_cidrs == [
        "10.0.0.7/32",
        "192.0.2.0/24",
    ]
    with pytest.raises(ValueError, match="no_proposal_cidrs"):
        TriageSettings(no_proposal_cidrs=["not-a-cidr"])


# ------------------------------------------------------------------ human approval (FR-12)


async def test_a_block_stays_proposed_and_nothing_is_approved_or_executed(
    mock_llm: MockProvider, add_alert, add_events, make_http_event
) -> None:
    """With the real respond service: the corroborated block is a pending proposal, never approved or executed."""
    await _extra_alert(rule_id="deception.trip", path="/.env", severity="critical")
    await _triage_critical(add_alert, add_events, make_http_event)
    async with session_scope() as s:
        rows = (await s.execute(select(ResponseActionRow))).scalars().all()
    assert [r.action_type for r in rows] == ["block_ip"]
    for r in rows:
        assert r.status == ActionStatus.PROPOSED.value
        assert r.approved_by is None and r.approved_at is None and r.executed_at is None


async def test_the_downgraded_proposal_also_waits_for_a_person(
    mock_llm: MockProvider, add_alert, add_events, make_http_event
) -> None:
    await _triage_critical(add_alert, add_events, make_http_event)
    async with session_scope() as s:
        rows = (await s.execute(select(ResponseActionRow))).scalars().all()
    assert [r.action_type for r in rows] == ["rate_limit"]
    assert rows[0].status == ActionStatus.PROPOSED.value and rows[0].executed_at is None


# ------------------------------------------------------------------ pure helpers


def test_is_deception_alert_markers() -> None:
    assert is_deception_alert("deception.trip")
    assert is_deception_alert("web.sqli", ["ai_canary"])
    assert is_deception_alert("web.sqli", [], {"deception_kind": "ai_canary"})
    assert not is_deception_alert("web.sqli", ["deception:passive"], {"deception_kind": "decoy_path"})


def test_corroboration_ok_needs_two_routes_not_one() -> None:
    assert not Corroboration(routes=("/a",)).ok
    assert Corroboration(routes=("/a", "/b")).ok
    assert Corroboration(deception=True).ok and Corroboration(actor="ai_agent").ok


def test_the_note_survives_the_reason_cut() -> None:
    note = no_corroboration_note("en", 1)
    out = append_note("x" * 600, note, 500)
    assert len(out) == 500 and out.endswith(note)


def test_in_no_proposal_range() -> None:
    assert in_no_proposal_range("10.0.0.5", ["10.0.0.0/8"])
    assert in_no_proposal_range("10.1.0.0/16", ["10.0.0.0/8"])  # a campaign prefix overlapping a listed range
    assert not in_no_proposal_range("203.0.113.1", ["10.0.0.0/8", "2001:db8::/32"])
    assert not in_no_proposal_range("203.0.113.1", [])
