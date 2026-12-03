"""Audit #40: proposals founded only on low-trust evidence.

``gate.*`` / ``deception.*`` events sent with a token that lacks the gate scope are marked ``ingest.trust=low`` at
ingest: anyone holding an ordinary ingest token can write them with any source IP. An automated proposal (rule, LLM,
policy) that rests only on such events is not stored; a person may still propose, but never gets auto-approval.
"""

from __future__ import annotations

import pytest
from sqlalchemy import select

from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.models.telemetry import EventRow
from tokiwa.db.session import session_scope
from tokiwa.respond.service import create_proposal, propose_action
from tokiwa.schemas.response import ActionProposal, ActionProposer, ActionStatus
from tokiwa.schemas.triage import ActionType
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")

IP = "198.51.100.40"


async def _event(*, low: bool) -> str:
    eid = new_id()
    labels = {"ingest.token": "agent-1", **({"ingest.trust": "low"} if low else {})}
    async with session_scope() as s:
        s.add(
            EventRow(
                id=eid,
                timestamp=utcnow(),
                kind="http",
                dataset="gate.http" if low else "nginx.access",
                source_ip=IP,
                data={"id": eid, "dataset": "gate.http", "labels": labels, "source": {"ip": IP}},
            )
        )
    return eid


async def _alert(incident_id: str, evidence: list[str]) -> str:
    aid = new_id()
    async with session_scope() as s:
        s.add(
            AlertRow(
                id=aid,
                fingerprint=aid,
                rule_id="web.sqli",
                detector="web.sqli",
                title="t",
                severity="high",
                category="sqli",
                source_ip=IP,
                details={},
                evidence_event_ids=evidence,
                incident_id=incident_id,
            )
        )
    return aid


def _proposal(incident_id: str, by: ActionProposer) -> ActionProposal:
    return ActionProposal(
        action_type=ActionType.BLOCK_IP, target=IP, reason="r", proposed_by=by, incident_id=incident_id
    )


async def _audits(action: str) -> list[AuditRow]:
    async with session_scope() as s:
        return list((await s.execute(select(AuditRow).where(AuditRow.action == action))).scalars())


async def _actions() -> int:
    async with session_scope() as s:
        return len(list((await s.execute(select(ResponseActionRow.id))).scalars()))


@pytest.mark.parametrize("by", [ActionProposer.RULE, ActionProposer.LLM, ActionProposer.POLICY])
async def test_automated_proposal_on_low_trust_evidence_only_is_dropped(spy, configure, by) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["block_ip"])
    inc = new_id()
    await _alert(inc, [await _event(low=True), await _event(low=True)])
    assert await propose_action(_proposal(inc, by)) is None
    assert await _actions() == 0 and spy.applied == []
    dropped = await _audits("response.propose_dropped_low_trust")
    assert len(dropped) == 1 and dropped[0].details["action_type"] == "block_ip"


async def test_one_trusted_event_keeps_the_automated_proposal(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["block_ip"])
    inc = new_id()
    await _alert(inc, [await _event(low=True)])
    await _alert(inc, [await _event(low=False)])  # e.g. the same attack also seen in the nginx log
    action = await propose_action(_proposal(inc, ActionProposer.RULE))
    assert action is not None and action.status != ActionStatus.PROPOSED  # auto-approved as before
    assert len(spy.applied) == 1


async def test_a_person_may_propose_but_it_is_never_auto_approved(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["block_ip"])
    inc = new_id()
    await _alert(inc, [await _event(low=True)])
    action = await create_proposal(_proposal(inc, ActionProposer.USER), actor="alice")
    assert action.status == ActionStatus.PROPOSED and spy.applied == []
    withheld = await _audits("response.auto_approve_withheld")
    assert [a.details["reason"] for a in withheld] == ["low_trust_evidence"]


async def test_alert_without_evidence_is_not_called_low_trust(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=False)
    inc = new_id()
    await _alert(inc, [])
    assert await propose_action(_proposal(inc, ActionProposer.RULE)) is not None
