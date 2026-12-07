"""Audit #129 (b) TTL escalation, #187 impact estimate, #186 XFF flag, #202 non-Gate paths.

All of these only inform the approver or lengthen a TTL; none of them lets anything run without approval.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from tokiwa.config import ResponseSettings
from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.models.telemetry import ActorSessionRow, EventRow
from tokiwa.db.session import session_scope
from tokiwa.respond import insight
from tokiwa.respond.service import approve_action, expire_due_actions, propose_action
from tokiwa.schemas.response import ActionProposal, ActionProposer, ActionStatus
from tokiwa.schemas.triage import ActionType
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")

IP = "198.51.100.40"


def _p(
    target: str = IP,
    action: ActionType = ActionType.BLOCK_IP,
    by: ActionProposer = ActionProposer.RULE,
    **kw: Any,
) -> ActionProposal:
    return ActionProposal(action_type=action, target=target, reason="rule: critical", proposed_by=by, **kw)


async def _run_to_expiry(target: str = IP, ttl: int | None = None) -> None:
    """Propose + approve + let the block run its course (expired)."""
    action = await propose_action(_p(target))
    assert action is not None
    await approve_action(action.id, actor="alice")
    await expire_due_actions(utcnow() + timedelta(days=3))


async def _event(
    *, ip: str = IP, dataset: str = "gate.http", labels: dict[str, str] | None = None, **extra: Any
) -> str:
    eid = new_id()
    data: dict[str, Any] = {
        "id": eid,
        "dataset": dataset,
        "labels": labels or {},
        "source": {"ip": ip},
        **extra,
    }
    async with session_scope() as s:
        s.add(
            EventRow(
                id=eid,
                timestamp=utcnow(),
                kind=extra.get("kind", "http"),
                dataset=dataset,
                source_ip=ip,
                data=data,
            )
        )
    return eid


async def _alert(evidence: list[str], incident_id: str | None = None) -> str:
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


async def _session(ip: str, ua: str, sid: str | None = None) -> str:
    sid = sid or new_id()
    now = utcnow()
    async with session_scope() as s:
        s.add(
            ActorSessionRow(
                id=sid,
                source_ip=ip,
                client_fingerprint=new_id()[:16],
                user_agent=ua,
                first_seen=now,
                last_seen=now,
                request_count=3,
                error_count=0,
                unique_paths=1,
                features={},
            )
        )
    return sid


async def _row(action_id: str) -> ResponseActionRow:
    async with session_scope() as s:
        row = await s.get(ResponseActionRow, action_id)
        assert row is not None
        s.expunge(row)
        return row


async def _audits(action: str) -> list[AuditRow]:
    async with session_scope() as s:
        return list((await s.execute(select(AuditRow).where(AuditRow.action == action))).scalars())


# ------------------------------------------------------------------------------------------- #129 (b)


def test_escalated_ttl_ladder_and_caps() -> None:
    s = ResponseSettings()  # 60 -> 360 -> 1440
    assert insight.escalated_ttl(0, 60, s) == (60, None)
    assert insight.escalated_ttl(1, 60, s) == (360, 360)
    assert insight.escalated_ttl(2, 60, s) == (1440, 1440)
    assert insight.escalated_ttl(9, 60, s) == (1440, 1440)  # the last step repeats
    assert insight.escalated_ttl(1, 720, s)[0] == 720  # never shortens a longer request
    assert insight.escalated_ttl(2, 60, ResponseSettings(max_ttl_minutes=500))[0] == 500


async def test_first_block_keeps_base_ttl_and_records_it(spy) -> None:  # type: ignore[no-untyped-def]
    action = await propose_action(_p())
    assert action is not None and action.ttl_minutes == 60
    info = action.result["ttl_escalation"]
    assert info["nth_block"] == 1 and info["applied"] is False


async def test_repeat_offender_ttl_grows_and_is_written_into_the_reason(spy) -> None:  # type: ignore[no-untyped-def]
    await _run_to_expiry()
    second = await propose_action(_p())
    assert second is not None and second.status is ActionStatus.PROPOSED
    assert second.ttl_minutes == 360
    assert "2 回目の遮断" in second.reason and "360" in second.reason
    assert second.result["ttl_escalation"] == {
        "nth_block": 2,
        "prior_blocks": 1,
        "base_ttl_minutes": 60,
        "lookback_days": 30,
        "applied": True,
        "step_minutes": 360,
        "ttl_minutes": 360,
    }
    assert any("2 回目" in n for n in second.result["validation_notes"])
    # The approved block really gets the escalated expiry (the executor request carries it too).
    done = await approve_action(second.id, actor="alice")
    assert done.expires_at is not None and done.executed_at is not None
    assert done.expires_at - done.executed_at == timedelta(minutes=360)
    assert spy.applied[-1].ttl_seconds == 360 * 60
    await expire_due_actions(utcnow() + timedelta(days=3))
    third = await propose_action(_p())
    assert third is not None and third.ttl_minutes == 1440


async def test_escalation_can_be_switched_off(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(ttl_escalation_enabled=False)
    await _run_to_expiry()
    again = await propose_action(_p())
    assert again is not None and again.ttl_minutes == 60 and "ttl_escalation" not in again.result


async def test_rejected_reverted_and_old_blocks_do_not_count(spy, configure) -> None:  # type: ignore[no-untyped-def]
    from tokiwa.respond.service import reject_action, revert_action

    a = await propose_action(_p())
    assert a is not None
    await reject_action(a.id, actor="alice")
    b = await propose_action(_p(IP, ActionType.BLOCK_IP, ActionProposer.USER))
    assert b is not None
    await approve_action(b.id, actor="alice")
    await revert_action(b.id, actor="alice")
    c = await propose_action(_p("198.51.100.41"))
    assert c is not None
    await approve_action(c.id, actor="alice")
    await expire_due_actions(utcnow() + timedelta(days=3))
    # Same type, different address: not the same target.
    fresh = await propose_action(_p())
    assert fresh is not None and fresh.ttl_minutes == 60
    # An old block outside the look-back does not count.
    async with session_scope() as s:
        row = await s.get(ResponseActionRow, c.id)
        assert row is not None
        row.executed_at = utcnow() - timedelta(days=31)
    other = await propose_action(_p("198.51.100.41"))
    assert other is not None and other.ttl_minutes == 60


async def test_prefix_overlap_is_not_counted(spy) -> None:  # type: ignore[no-untyped-def]
    await _run_to_expiry("198.51.100.0/24")
    single = await propose_action(_p("198.51.100.7"))
    assert single is not None and single.ttl_minutes == 60


async def test_explicit_person_ttl_is_not_overridden_but_default_is(spy) -> None:  # type: ignore[no-untyped-def]
    await _run_to_expiry()
    explicit = await propose_action(_p(by=ActionProposer.USER, ttl_minutes=30))
    assert explicit is not None and explicit.ttl_minutes == 30
    assert explicit.result["ttl_escalation"]["skipped"] == "explicit_ttl"
    # The same person without a TTL gets the ladder.
    async with session_scope() as s:
        row = await s.get(ResponseActionRow, explicit.id)
        assert row is not None
        row.status = ActionStatus.REJECTED.value
    default = await propose_action(_p(by=ActionProposer.USER))
    assert default is not None and default.ttl_minutes == 360


async def test_auto_approved_proposal_keeps_the_base_ttl(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["tarpit"])
    first = await propose_action(_p(action=ActionType.TARPIT))
    assert first is not None and first.status is ActionStatus.ACTIVE
    await expire_due_actions(utcnow() + timedelta(days=3))
    again = await propose_action(_p(action=ActionType.TARPIT))
    assert again is not None and again.status is ActionStatus.ACTIVE
    assert again.ttl_minutes == 60
    assert again.result["ttl_escalation"]["skipped"] == "auto_approved"
    assert again.expires_at is not None and again.executed_at is not None
    assert again.expires_at - again.executed_at == timedelta(minutes=60)
    assert "自動承認のため段階延長は適用しない" in again.reason


async def test_escalated_proposal_still_waits_for_a_person(spy) -> None:  # type: ignore[no-untyped-def]
    await _run_to_expiry()
    spy.applied.clear()
    again = await propose_action(_p())
    assert again is not None and again.status is ActionStatus.PROPOSED and spy.applied == []


# ------------------------------------------------------------------------------------------- #129 (a)


async def _active_block(spy: Any) -> ResponseActionRow:
    action = await propose_action(_p(alert_id="alert-a"))
    assert action is not None
    done = await approve_action(action.id, actor="alice")
    return await _row(done.id)


async def test_extension_is_off_by_default(spy) -> None:  # type: ignore[no-untyped-def]
    row = await _active_block(spy)
    await propose_action(_p(alert_id="alert-b"))
    assert (await _row(row.id)).expires_at == row.expires_at
    assert await _audits("response.extend") == []


async def test_extension_slides_the_expiry_for_new_evidence_only(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(extend_on_evidence=True)
    row = await _active_block(spy)
    assert row.expires_at is not None and row.executed_at is not None
    # Make the block nearly expired, then bring new evidence.
    soon = utcnow() + timedelta(minutes=5)
    async with session_scope() as s:
        r = await s.get(ResponseActionRow, row.id)
        assert r is not None
        r.expires_at = soon
    await propose_action(_p(alert_id="alert-b"))
    after = await _row(row.id)
    assert after.expires_at is not None and after.expires_at >= utcnow() + timedelta(minutes=59)
    assert after.expires_at <= utcnow() + timedelta(minutes=61)
    (entry,) = await _audits("response.extend")
    assert entry.target == row.id and entry.details["ref"] == "alert-b"
    assert after.result["extensions"][0]["ref"] == "alert-b"
    # The same alert again, or the alert the action started from: nothing more.
    before = after.expires_at
    await propose_action(_p(alert_id="alert-b"))
    await propose_action(_p(alert_id="alert-a"))
    assert (await _row(row.id)).expires_at == before
    assert len(await _audits("response.extend")) == 1
    # What the approver saw is untouched.
    assert after.result["approval_snapshot"]["ttl_minutes"] == 60


async def test_extension_never_passes_the_cap(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(extend_on_evidence=True, max_ttl_minutes=90)
    row = await _active_block(spy)
    assert row.executed_at is not None
    async with session_scope() as s:
        r = await s.get(ResponseActionRow, row.id)
        assert r is not None
        r.executed_at = utcnow() - timedelta(minutes=80)
        r.expires_at = utcnow() + timedelta(minutes=5)
    await propose_action(_p(alert_id="alert-b"))
    after = await _row(row.id)
    assert after.expires_at is not None
    assert after.expires_at - after.executed_at <= timedelta(minutes=90) + timedelta(seconds=1)  # type: ignore[operator]


async def test_nftables_actions_are_not_extended(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(extend_on_evidence=True, nftables_enabled=True)
    action = await propose_action(_p(action=ActionType.NFTABLES_BLOCK, alert_id="alert-a"))
    assert action is not None
    done = await approve_action(action.id, actor="alice")
    async with session_scope() as s:
        r = await s.get(ResponseActionRow, done.id)
        assert r is not None
        r.expires_at = utcnow() + timedelta(minutes=5)
    await propose_action(_p(action=ActionType.NFTABLES_BLOCK, alert_id="alert-b"))
    assert (await _row(done.id)).expires_at < utcnow() + timedelta(minutes=10)  # type: ignore[operator]


# ------------------------------------------------------------------------------------------- #187


async def test_impact_estimate_is_recorded_for_a_quiet_address(spy) -> None:  # type: ignore[no-untyped-def]
    await _session(IP, "curl/8")
    action = await propose_action(_p())
    assert action is not None
    est = action.result["impact_estimate"]
    assert est["sessions"] == 1 and est["exceeded"] == [] and est["login_users"] is None
    assert "flags" not in action.result


async def test_busy_address_is_not_auto_approved_and_is_flagged(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["tarpit"], impact_max_sessions=3)
    for i in range(5):
        await _session(IP, f"Mozilla/5.0 agent-{i}")
    action = await propose_action(_p(action=ActionType.TARPIT))
    assert action is not None and action.status is ActionStatus.PROPOSED and spy.applied == []
    assert action.result["flags"] == ["high_impact"]
    assert "sessions" in action.result["impact_estimate"]["exceeded"]
    assert "影響見積もり" in action.reason
    (withheld,) = await _audits("response.auto_approve_withheld")
    assert withheld.details["reason"] == "high_impact"
    # A person can still approve it.
    done = await approve_action(action.id, actor="alice")
    assert done.status is ActionStatus.ACTIVE


async def test_quiet_address_is_still_auto_approved(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["tarpit"])
    await _session(IP, "curl/8")
    action = await propose_action(_p(action=ActionType.TARPIT))
    assert action is not None and action.status is ActionStatus.ACTIVE


async def test_the_evidence_own_sessions_do_not_trip_the_limit(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["tarpit"], impact_max_sessions=1)
    ev = []
    for i in range(4):
        sid = await _session(IP, f"rotating-{i}")
        ev.append(await _event(session_id=sid, http={"user_agent": f"rotating-{i}"}))
    aid = await _alert(ev)
    action = await propose_action(_p(action=ActionType.TARPIT, alert_id=aid))
    assert action is not None and action.status is ActionStatus.ACTIVE
    assert action.result["impact_estimate"]["sessions"] == 4
    assert action.result["impact_estimate"]["other_sessions"] == 0


async def test_many_successful_logins_withhold_auto_approval(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(auto_approve_enabled=True, auto_approve_actions=["tarpit"])
    for user in ("alice", "bob"):
        await _event(
            kind="auth", labels={insight.AUTH_OUTCOME_LABEL: "success", insight.AUTH_USER_LABEL: user}
        )
    await _event(kind="auth", labels={insight.AUTH_OUTCOME_LABEL: "failure", insight.AUTH_USER_LABEL: "eve"})
    action = await propose_action(_p(action=ActionType.TARPIT))
    assert action is not None and action.status is ActionStatus.PROPOSED
    assert action.result["impact_estimate"]["login_users"] == 2
    assert action.result["impact_estimate"]["exceeded"] == ["login_users"]


async def test_impact_estimate_can_be_switched_off(spy, configure) -> None:  # type: ignore[no-untyped-def]
    configure(impact_window_hours=0)
    action = await propose_action(_p())
    assert action is not None and "impact_estimate" not in action.result


async def test_range_target_estimate_scans_in_python(spy) -> None:  # type: ignore[no-untyped-def]
    await _session("198.51.100.3", "a")
    await _session("198.51.100.200", "b")
    await _session("203.0.113.3", "outside")
    est = await insight.impact_estimate("198.51.100.0/24", ResponseSettings(), utcnow())
    assert est is not None and est["sessions"] == 2 and est["user_agents"] == 2


# ------------------------------------------------------------------------------------------- #186


async def test_xff_derived_evidence_is_flagged_in_details_and_reason(spy) -> None:  # type: ignore[no-untyped-def]
    ev = await _event(labels={"gate.peer_ip": "10.0.0.7"})
    aid = await _alert([ev])
    action = await propose_action(_p(alert_id=aid))
    assert action is not None
    assert action.result["xff_derived"] is True and action.result["flags"] == ["xff_derived"]
    assert action.result["xff"] == {"events": 1, "of_events": 1, "peer_ips": ["10.0.0.7"]}
    assert "X-Forwarded-For 由来" in action.reason
    assert action.status is ActionStatus.PROPOSED


async def test_direct_evidence_is_not_flagged(spy) -> None:  # type: ignore[no-untyped-def]
    aid = await _alert([await _event()])
    action = await propose_action(_p(alert_id=aid))
    assert action is not None and "xff_derived" not in action.result
    # A peer label equal to the source is not "derived".
    aid2 = await _alert([await _event(labels={"gate.peer_ip": IP})])
    other = await propose_action(_p("198.51.100.41", alert_id=aid2))
    assert other is not None and "xff_derived" not in other.result


# ------------------------------------------------------------------------------------------- #202


async def test_non_gate_paths_are_reported_on_gate_actions(spy) -> None:  # type: ignore[no-untyped-def]
    await _event(dataset="gate.http")
    await _event(dataset="nginx.access")
    await _event(dataset="nginx.access")
    action = await propose_action(_p())
    assert action is not None
    cov = action.result["gate_coverage"]
    assert cov["non_gate_datasets"] == ["nginx.access"] and cov["covered_by_gate"] is False
    assert cov["datasets"] == {"gate.http": 1, "nginx.access": 2}
    assert "non_gate_path" in action.result["flags"]
    assert any("Gate を通らない" in n for n in action.result["validation_notes"])


async def test_gate_only_address_has_no_warning_and_nftables_has_no_check(spy, configure) -> None:  # type: ignore[no-untyped-def]
    await _event(dataset="gate.http")
    await _event(dataset="deception.trip")  # derived from a request, not a path of its own
    action = await propose_action(_p())
    assert action is not None
    assert action.result["gate_coverage"]["covered_by_gate"] is True
    assert "flags" not in action.result
    await _event(ip="198.51.100.77", dataset="nginx.access")
    configure(nftables_enabled=True)
    nft = await propose_action(_p("198.51.100.77", ActionType.NFTABLES_BLOCK))
    assert nft is not None and "gate_coverage" not in nft.result  # a kernel drop covers every path
