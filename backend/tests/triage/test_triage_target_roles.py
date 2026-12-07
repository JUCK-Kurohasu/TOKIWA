"""Audit #217: ``attacker_ip`` / ``victim_ip`` entities (set by net_ids) decide which address a response targets.

The alerts here are built by hand: the net_ids side that sets these entities is another lane.
"""

from __future__ import annotations

import pytest

from tokiwa.db.models.detection import AlertRow
from tokiwa.schemas.common import Severity
from tokiwa.schemas.triage import ActionType, RecommendedAction, TriageRecord, TriageResult
from tokiwa.triage.evidence import (
    TriageContext,
    TriageSubject,
    alert_subject,
    incident_subject,
    role_filtered_targets,
)
from tokiwa.triage.fallback import rule_based_triage

pytestmark = pytest.mark.usefixtures("settings")

ATTACKER = "198.51.100.66"
VICTIM = "203.0.113.5"


def _subject(**kw: object) -> TriageSubject:
    base: dict[str, object] = {
        "kind": "alert",
        "id": "a1",
        "title": "ET EXPLOIT",
        "severity": Severity.CRITICAL,
        "category": "ids",
        "rule_ids": ["suricata:1"],
        "source_ips": [VICTIM],  # the IDS event's source is the victim server (reply direction)
    }
    base.update(kw)
    return TriageSubject.model_validate(base)


def _row(
    *,
    detector: str = "net.ids_alert",
    source_ip: str | None = VICTIM,
    entities: dict[str, str] | None = None,
    severity: str = "critical",
    rule_id: str = "suricata:1",
) -> AlertRow:
    return AlertRow(
        id="a1",
        fingerprint="f",
        rule_id=rule_id,
        detector=detector,
        title="t",
        severity=severity,
        category="ids",
        source_ip=source_ip,
        entities=entities or {},
        details={},
        evidence_event_ids=[],
        count=1,
        confidence=0.8,
    )


def test_without_roles_nothing_changes() -> None:
    assert role_filtered_targets([VICTIM], [VICTIM]) == [VICTIM]
    r = rule_based_triage(_subject(), ["e1"], [VICTIM], lang="en")
    assert [a.target for a in r.recommended_actions] == [VICTIM]


def test_attacker_ip_is_the_target_even_when_it_is_not_the_event_source() -> None:
    subject = _subject(attacker_ips=[ATTACKER], victim_ips=[VICTIM])
    r = rule_based_triage(subject, ["e1"], [VICTIM], lang="en")
    assert [(a.action_type, a.target) for a in r.recommended_actions] == [(ActionType.BLOCK_IP, ATTACKER)]


def test_victim_ip_is_never_a_target() -> None:
    subject = _subject(victim_ips=[VICTIM])
    assert rule_based_triage(subject, ["e1"], [VICTIM]).recommended_actions == []
    assert role_filtered_targets([VICTIM], [VICTIM], (), [VICTIM]) == []
    # An address that is both is a victim.
    assert role_filtered_targets([], [VICTIM], [VICTIM], [VICTIM]) == []


def test_with_an_attacker_known_other_sources_are_not_guessed() -> None:
    assert role_filtered_targets(["192.0.2.9", ATTACKER], ["192.0.2.9"], [ATTACKER], []) == [ATTACKER]


def test_alert_subject_reads_the_entities() -> None:
    s = alert_subject(_row(entities={"attacker_ip": ATTACKER, "victim_ip": VICTIM}))
    assert s.attacker_ips == [ATTACKER] and s.victim_ips == [VICTIM] and s.untargetable_ips == []


def test_zeek_software_notice_without_attacker_yields_no_proposal() -> None:
    """net.ids_alert without attacker_ip keeps source_ip (maybe our own host) but must never become a target."""
    row = _row(
        rule_id="zeek:Software::Vulnerable_Version", severity="critical", entities={"source_ip": VICTIM}
    )
    subject = alert_subject(row)
    assert subject.source_ips == [VICTIM] and subject.untargetable_ips == [VICTIM]
    r = rule_based_triage(subject, ["e1"], [VICTIM], lang="en")
    assert r.recommended_actions == []
    # Even when the severity says "block" and the model asks for it.
    assert (
        role_filtered_targets(subject.source_ips, [VICTIM], subject.attacker_ips, subject.no_target_ips) == []
    )


def test_ids_alert_with_attacker_is_not_untargetable_but_other_detectors_are_unaffected() -> None:
    web = _row(detector="web.sqli", source_ip=VICTIM, rule_id="web.sqli")
    assert alert_subject(web).untargetable_ips == []  # a web alert's source is the client: old behaviour
    r = rule_based_triage(alert_subject(web), ["e1"], [VICTIM], lang="en")
    assert [a.target for a in r.recommended_actions] == [VICTIM]


def test_incident_keeps_a_source_that_a_non_ids_alert_also_reports() -> None:
    from datetime import UTC, datetime

    from tokiwa.db.models.detection import IncidentRow

    now = datetime.now(UTC)
    ids_a = _row(rule_id="zeek:Weird::x", severity="low")
    ids_a.last_seen = now
    web = _row(detector="web.sqli", source_ip=ATTACKER, rule_id="web.sqli", severity="high")
    web.id = "a2"
    web.last_seen = now
    ids_b = _row(source_ip=ATTACKER, rule_id="zeek:Weird::y", severity="low")
    ids_b.id = "a3"
    ids_b.last_seen = now
    inc = IncidentRow(
        id="i1",
        title="t",
        severity="high",
        category="x",
        source_ips=[VICTIM, ATTACKER],
        first_seen=now,
        last_seen=now,
        alert_count=3,
    )
    subject = incident_subject(inc, [ids_a, web, ids_b])
    assert subject.untargetable_ips == [VICTIM]  # ATTACKER is also reported by the web alert
    assert role_filtered_targets(
        subject.source_ips, [VICTIM, ATTACKER], subject.attacker_ips, subject.no_target_ips
    ) == [ATTACKER]


async def test_llm_proposals_follow_the_roles(monkeypatch: pytest.MonkeyPatch, make_http_event) -> None:  # type: ignore[no-untyped-def]
    from tokiwa.respond import service as respond_service
    from tokiwa.triage.service import TriageService

    ev = make_http_event("/x", ip=VICTIM)
    ctx = TriageContext(evidence_ids=[ev.id], events=[ev])
    result = TriageResult(
        severity="high",
        category="ids",
        confidence=0.9,
        actor_type="automated_scanner",
        ai_agent_likelihood=0.1,
        attack_stage="initial_access",
        summary="s",
        rationale="r",
        evidence_ids=[ev.id],
        recommended_actions=[
            RecommendedAction(action_type="block_ip", target=VICTIM, reason="r"),
            RecommendedAction(action_type="block_ip", target=ATTACKER, reason="r"),
            RecommendedAction(action_type="block_ip", target="192.0.2.77", reason="r"),
        ],
    )
    record = TriageRecord(result=result, tier="deep", prompt_version="x")
    proposed: list[str] = []

    async def fake_propose(proposal):  # type: ignore[no-untyped-def]
        proposed.append(proposal.target)

    monkeypatch.setattr(respond_service, "propose_action", fake_propose)
    subject = _subject(attacker_ips=[ATTACKER], victim_ips=[VICTIM])
    await TriageService()._propose_actions(record, ctx, alert_id="a1", incident_id=None, subject=subject)
    assert proposed == [ATTACKER]  # not the victim, not an unrelated address
    proposed.clear()
    # An IDS alert without attacker_ip: no target at all, even for a model proposal on the event source.
    await TriageService()._propose_actions(
        record, ctx, alert_id="a1", incident_id=None, subject=_subject(untargetable_ips=[VICTIM])
    )
    assert proposed == []
    # Alerts without any role keep the old behaviour: an evidenced source address.
    await TriageService()._propose_actions(record, ctx, alert_id="a1", incident_id=None, subject=_subject())
    assert proposed == [VICTIM]
