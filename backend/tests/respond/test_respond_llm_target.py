"""Issue #194: an LLM proposal inside a multi-source incident, and LLM proposals under auto-approval.

(2) A detector-set CVE key can merge the alerts of several source IPs into one incident. A model that reads the
    whole incident can then be steered into proposing a block on a third party's address. In a multi-source incident
    the target must be a source IP of an alert that has evidence events from it (or a prefix containing one).
(3) ``response.auto_approve_llm_proposals`` (default false): an LLM proposal is not auto-approved.
"""

from __future__ import annotations

import pytest
from sqlalchemy import select

from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.models.telemetry import EventRow
from tokiwa.db.session import session_scope
from tokiwa.respond.service import propose_action
from tokiwa.schemas.response import ActionProposal, ActionProposer, ActionStatus
from tokiwa.schemas.triage import ActionType
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")

ATTACKER = "198.51.100.10"
THIRD_PARTY = "203.0.113.77"
DROPPED = "response.propose_dropped_unsupported_target"


async def _event(ip: str) -> str:
    eid = new_id()
    async with session_scope() as s:
        s.add(
            EventRow(
                id=eid,
                timestamp=utcnow(),
                kind="http",
                dataset="nginx.access",
                source_ip=ip,
                data={"id": eid, "dataset": "nginx.access", "labels": {}, "source": {"ip": ip}},
            )
        )
    return eid


async def _alert(incident_id: str, ip: str | None, *, evidence: list[str] | None) -> str:
    aid = new_id()
    async with session_scope() as s:
        s.add(
            AlertRow(
                id=aid,
                fingerprint=aid,
                rule_id="web.cve",
                detector="web.cve",
                title="t",
                severity="high",
                category="exploit",
                source_ip=ip,
                details={"cve": "CVE-2021-44228"},
                evidence_event_ids=evidence or [],
                incident_id=incident_id,
            )
        )
    return aid


def _proposal(
    target: str,
    by: ActionProposer = ActionProposer.LLM,
    *,
    incident_id: str | None = None,
    alert_id: str | None = None,
    action: ActionType = ActionType.BLOCK_IP,
) -> ActionProposal:
    return ActionProposal(
        action_type=action,
        target=target,
        reason="evidence says so",
        proposed_by=by,
        incident_id=incident_id,
        alert_id=alert_id,
    )


async def _audits(action: str) -> list[AuditRow]:
    async with session_scope() as s:
        return list((await s.execute(select(AuditRow).where(AuditRow.action == action))).scalars())


async def _stored() -> list[ResponseActionRow]:
    async with session_scope() as s:
        return list((await s.execute(select(ResponseActionRow))).scalars())


async def _multi_source_incident(*, third_party_evidence: bool) -> str:
    """The attacker's alert has evidence; the third party's alert merged in by the CVE key may have none."""
    inc = new_id()
    await _alert(inc, ATTACKER, evidence=[await _event(ATTACKER)])
    await _alert(inc, THIRD_PARTY, evidence=[await _event(THIRD_PARTY)] if third_party_evidence else None)
    return inc


# ---------------------------------------------------------------- (2) multi-source incidents


async def test_llm_target_without_own_evidence_is_dropped_and_audited(caplog) -> None:  # type: ignore[no-untyped-def]
    inc = await _multi_source_incident(third_party_evidence=False)
    with caplog.at_level("WARNING", logger="tokiwa.respond.service"):
        assert await propose_action(_proposal(THIRD_PARTY, incident_id=inc)) is None
    assert await _stored() == []
    (audit,) = await _audits(DROPPED)
    assert audit.actor == "llm" and audit.target == THIRD_PARTY
    assert audit.details["incident_id"] == inc
    assert sorted(audit.details["source_ips"]) == sorted([ATTACKER, THIRD_PARTY])
    assert any("not evidenced" in r.getMessage() for r in caplog.records)


async def test_llm_target_only_in_another_ips_evidence_is_dropped() -> None:
    """The target appears in a *different* IP's alert (e.g. its payload / XFF), but no alert originates from it."""
    inc = new_id()
    await _alert(inc, ATTACKER, evidence=[await _event(ATTACKER)])
    await _alert(inc, "192.0.2.5", evidence=[await _event("192.0.2.5")])
    # The target's address is only *mentioned* by an event that originates from the attacker.
    eid = new_id()
    async with session_scope() as s:
        s.add(
            EventRow(
                id=eid,
                timestamp=utcnow(),
                kind="http",
                dataset="nginx.access",
                source_ip=ATTACKER,
                data={"id": eid, "source": {"ip": ATTACKER}, "http": {"xff": THIRD_PARTY}},
            )
        )
    await _alert(inc, ATTACKER, evidence=[eid])
    assert await propose_action(_proposal(THIRD_PARTY, incident_id=inc)) is None
    assert await _stored() == []
    assert len(await _audits(DROPPED)) == 1


async def test_alert_source_ip_whose_evidence_comes_from_elsewhere_is_dropped() -> None:
    """A detector may set alert.source_ip freely; the evidence events must really originate from that address."""
    inc = new_id()
    await _alert(inc, ATTACKER, evidence=[await _event(ATTACKER)])
    await _alert(
        inc, THIRD_PARTY, evidence=[await _event(ATTACKER)]
    )  # claims THIRD_PARTY, evidence is the attacker's
    assert await propose_action(_proposal(THIRD_PARTY, incident_id=inc)) is None
    assert len(await _audits(DROPPED)) == 1


async def test_llm_target_with_its_own_evidence_is_accepted() -> None:
    inc = await _multi_source_incident(third_party_evidence=True)
    for ip in (ATTACKER, THIRD_PARTY):
        action = await propose_action(_proposal(ip, incident_id=inc))
        assert action is not None and action.target == ip
    assert await _audits(DROPPED) == []


async def test_alert_scoped_proposal_is_unchanged() -> None:
    """Triage's alert-level call (alert_id, with its incident_id) rests on that one alert's evidence: not checked."""
    inc = await _multi_source_incident(third_party_evidence=False)
    async with session_scope() as s:
        alert_id = (
            await s.execute(
                select(AlertRow.id).where(AlertRow.incident_id == inc, AlertRow.source_ip == THIRD_PARTY)
            )
        ).scalar_one()
    for kwargs in ({"alert_id": alert_id}, {"alert_id": alert_id, "incident_id": inc}):
        assert await propose_action(_proposal(THIRD_PARTY, **kwargs)) is not None  # type: ignore[arg-type]
    assert await _audits(DROPPED) == []


@pytest.mark.parametrize(
    ("ips", "target"),
    [
        (["198.51.100.10", "198.51.100.77"], "198.51.100.0/24"),  # campaign prefix covering both
        (["198.51.100.10", "192.0.2.5"], "198.51.100.0/24"),  # contains one of two sources
        (["2001:db8:1::10", "2001:db8:1::99"], "2001:db8:1::/64"),
    ],
)
async def test_prefix_containing_an_evidenced_source_is_accepted(ips: list[str], target: str) -> None:
    inc = new_id()
    for ip in ips:
        await _alert(inc, ip, evidence=[await _event(ip)])
    action = await propose_action(_proposal(target, incident_id=inc))
    assert action is not None and action.target == target
    assert await _audits(DROPPED) == []


async def test_prefix_containing_no_evidenced_source_is_dropped() -> None:
    inc = await _multi_source_incident(third_party_evidence=False)
    # 203.0.113.0/24 contains the third party's *unevidenced* alert source only.
    assert await propose_action(_proposal("203.0.113.0/24", incident_id=inc)) is None
    assert await propose_action(_proposal("192.0.2.0/24", incident_id=inc)) is None
    assert len(await _audits(DROPPED)) == 2
    assert await _stored() == []


async def test_rate_limit_and_tarpit_are_checked_like_block() -> None:
    inc = await _multi_source_incident(third_party_evidence=False)
    for action in (ActionType.RATE_LIMIT, ActionType.TARPIT, ActionType.NFTABLES_BLOCK):
        assert await propose_action(_proposal(THIRD_PARTY, incident_id=inc, action=action)) is None
    assert len(await _audits(DROPPED)) == 3


# ---- left unchanged


async def test_single_source_incident_is_unchanged() -> None:
    inc = new_id()
    await _alert(inc, ATTACKER, evidence=None)  # no evidence at all: not this check's business
    await _alert(inc, ATTACKER, evidence=None)
    action = await propose_action(_proposal(ATTACKER, incident_id=inc))
    assert action is not None
    assert await _audits(DROPPED) == []


async def test_proposal_without_incident_or_alert_is_unchanged() -> None:
    assert await propose_action(_proposal(THIRD_PARTY)) is not None


async def test_rule_policy_and_user_proposals_in_a_multi_source_incident_are_unchanged() -> None:
    inc = await _multi_source_incident(third_party_evidence=False)
    for by in (ActionProposer.RULE, ActionProposer.POLICY, ActionProposer.USER):
        action = await propose_action(_proposal(THIRD_PARTY, by, incident_id=inc))
        assert action is not None, by
    assert await _audits(DROPPED) == []


async def test_non_network_llm_proposal_is_unchanged() -> None:
    inc = await _multi_source_incident(third_party_evidence=False)
    p = ActionProposal(
        action_type=ActionType.NOTIFY,
        target="incident-1",
        reason="r",
        proposed_by=ActionProposer.LLM,
        incident_id=inc,
    )
    assert await propose_action(p) is not None
    assert await _audits(DROPPED) == []


# ---------------------------------------------------------------- (3) auto_approve_llm_proposals


async def _withheld() -> list[AuditRow]:
    return await _audits("response.auto_approve_withheld")


async def test_llm_proposal_is_not_auto_approved_by_default(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["block_ip"])
    action = await propose_action(_proposal(ATTACKER))
    assert action is not None and action.status is ActionStatus.PROPOSED
    assert action.approved_by is None and spy.applied == []  # FR-12
    (audit,) = await _withheld()
    assert audit.details["reason"] == "llm_proposal"


async def test_llm_proposal_is_auto_approved_when_opted_in(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["block_ip"], auto_approve_llm_proposals=True)
    action = await propose_action(_proposal(ATTACKER))
    assert action is not None and action.status is ActionStatus.ACTIVE and action.approved_by == "policy"
    assert [r.target for r in spy.applied] == [ATTACKER]
    assert await _withheld() == []


async def test_opt_in_does_not_lift_other_blockers(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["block_ip"], auto_approve_llm_proposals=True)
    action = await propose_action(_proposal("198.51.100.0/24"))  # a range: a human decides
    assert action is not None and action.status is ActionStatus.PROPOSED and spy.applied == []
    (audit,) = await _withheld()
    assert audit.details["reason"] == "range_target"


async def test_llm_proposal_reason_comes_last(spy, configure) -> None:  # type: ignore[no-untyped-def]
    """Existing reasons keep their order: a range target is still reported as ``range_target``, not llm_proposal."""
    configure(auto_approve_enabled=True, auto_approve_actions=["block_ip"])
    action = await propose_action(_proposal("198.51.100.0/24"))
    assert action is not None and action.status is ActionStatus.PROPOSED
    (audit,) = await _withheld()
    assert audit.details["reason"] == "range_target"


@pytest.mark.parametrize("by", [ActionProposer.RULE, ActionProposer.POLICY])
async def test_rule_and_policy_proposals_are_still_auto_approved(by, spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["block_ip"])
    action = await propose_action(_proposal(ATTACKER, by))
    assert action is not None and action.status is ActionStatus.ACTIVE
    assert await _withheld() == []


async def test_nothing_runs_without_approval_by_default(spy) -> None:  # type: ignore[no-untyped-def]
    """FR-12 with default settings: an LLM proposal (even an accepted one) executes nothing."""
    inc = await _multi_source_incident(third_party_evidence=True)
    action = await propose_action(_proposal(THIRD_PARTY, incident_id=inc))
    assert action is not None and action.status is ActionStatus.PROPOSED
    assert spy.applied == []
