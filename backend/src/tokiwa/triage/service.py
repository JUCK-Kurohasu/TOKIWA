"""LLM triage service (FR-07): rules first, LLM assist, tiered escalation, evidence validation.

Pipeline for one alert / incident:

1. Build the subject + evidence context (``triage.evidence``). Below ``min_severity_for_llm`` (or with no
   evidence events) -> rule verdict only (``tier="rules"``).
2. fast tier -> escalate to deep when ``confidence < escalate_confidence_below`` or
   ``max(rule severity, verdict severity) >= escalate_severity``. A failed deep call keeps the fast verdict.
3. Evidence validation: ids that were not shown are removed and recorded in ``rejected_evidence_ids``. With no
   valid id left, retry once with an explicit reminder; still nothing -> rule verdict.
4. Budget exceeded / refusal / invalid output -> rule verdict (detection never stops).
5. Store a :class:`TriageRecord` on the row (alerts -> ``status=triaged``), publish ``*.updated``. Alert status
   writes are conditional UPDATEs (``new -> triaging``, ``new|triaging -> triaged``): a status a human set while
   triage was running (false_positive, acknowledged, resolved) is never overwritten (lost update found with
   audit #166).
6. ``recommended_actions`` -> ``respond.service.propose_action`` only for targets that are source IPs seen in
   the evidence. Proposals always go through the human approval workflow (respond module).

Concurrency: at most ``triage.max_concurrent`` triages run at once; one target is never triaged twice in
parallel (auto-triggers for a busy incident are coalesced into one re-run). Incident re-triage on
``incident.updated`` happens only when the incident's material signature (severity, kill chain, AI score
bucket, boost tags, category) changed, which bounds LLM cost for long-running incidents.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import case, func, or_, select, update

from tokiwa.bus import bus
from tokiwa.config import TriageSettings, get_settings
from tokiwa.correlate import scoring
from tokiwa.correlate.service import correlation_lock
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.telemetry import ActorSessionRow
from tokiwa.db.sanitize import clean_json
from tokiwa.db.session import session_scope
from tokiwa.enrich.campaign import campaign_prefix
from tokiwa.llm.base import LLMPurpose, LLMTier, StructuredRequest
from tokiwa.llm.gateway import LLMGateway, get_gateway
from tokiwa.llm.prompting import PromptTemplate
from tokiwa.respond import service as respond_service
from tokiwa.runtime import on_startup, periodic
from tokiwa.schemas.alerts import Alert, AlertStatus, Incident, IncidentStatus
from tokiwa.schemas.common import ActorType, Severity
from tokiwa.schemas.events import Event
from tokiwa.schemas.response import ActionProposal, ActionProposer
from tokiwa.schemas.triage import ActionType, TriageRecord, TriageResult
from tokiwa.triage.attribution import is_rule_based, llm_actor_tiebreak, previous_llm_verdict
from tokiwa.triage.corroboration import (
    append_note,
    corroborate,
    in_no_proposal_range,
    no_corroboration_note,
)
from tokiwa.triage.evidence import (
    TriageContext,
    TriageSubject,
    alert_subject,
    incident_subject,
    load_context,
    role_filtered_targets,
    rule_actor_type,
    select_alert_evidence,
    select_incident_evidence,
    validate_evidence_ids,
)
from tokiwa.triage.fallback import RULES_PROMPT_VERSION, rule_based_triage
from tokiwa.triage.prompts import TRIAGE_ALERT, TRIAGE_INCIDENT, build_prompt, system_prompt
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

# Alert statuses triage itself sets; anything else was set by a human and is left alone.
_TRIAGE_OWNED = (AlertStatus.NEW, AlertStatus.TRIAGING)
# An escalated alert may be re-triaged from these (never from a status a human set). Audit #74.
_RERUN_OWNED = (AlertStatus.NEW, AlertStatus.TRIAGING, AlertStatus.TRIAGED)


def _rowcount(result: Any) -> int:
    """Rows matched by an UPDATE (``Result`` is typed without ``rowcount``; the cursor result has it)."""
    return int(getattr(result, "rowcount", 0) or 0)


TIER_RULES = "rules"
_SIGNATURE_TAGS = frozenset({scoring.TAG_KEV, scoring.TAG_AI_AGENT, scoring.TAG_PORT_REQUEST})
_MAX_ALERTS_PER_INCIDENT = 500
_MAX_REASON_CHARS = 500
_MAX_SIGNATURES = 10_000  # bound memory of the re-triage gate (oldest entries are forgotten)


# ------------------------------------------------------------------------------------------- pure decisions


def wants_llm(severity: Severity | str, cfg: TriageSettings) -> bool:
    """Cost control: only subjects at or above ``min_severity_for_llm`` are sent to the LLM automatically."""
    return Severity(severity).at_least(cfg.min_severity_for_llm)


MOCK_PROVIDER = "mock"


def record_is_rule_based(record: TriageRecord) -> bool:
    """True for the rule verdict and for verdicts produced by the mock provider (no LLM was called)."""
    return is_rule_based(record)


def should_escalate(result: TriageResult, subject_severity: Severity | str, cfg: TriageSettings) -> bool:
    """fast -> deep when the fast verdict is unsure or the stakes are high (rule or verdict severity)."""
    if result.confidence < cfg.escalate_confidence_below:
        return True
    return Severity.max(Severity(result.severity), Severity(subject_severity)).at_least(cfg.escalate_severity)


def incident_signature(inc: Incident) -> tuple[Any, ...]:
    """Material state of an incident; re-triage only when it changes (fields triage itself writes excluded)."""
    return (
        str(inc.severity),
        tuple(inc.kill_chain),
        round(inc.ai_score or 0.0, 1),
        tuple(sorted(t for t in inc.tags if t in _SIGNATURE_TAGS)),
        str(inc.category),
    )


# ------------------------------------------------------------------------------------------- service


@dataclass
class _Attempt:
    result: TriageResult | None
    tier: str
    model: str | None = None
    provider: str | None = None
    call_id: str | None = None
    status: str = "ok"
    rejected: list[str] = field(default_factory=list)


class TriageService:
    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._sem: asyncio.Semaphore | None = None
        self._sem_size = 0
        self._guards: dict[str, list[Any]] = {}  # key -> [Lock, refcount]
        self._dirty: set[str] = set()
        self._last_sig: dict[str, tuple[Any, ...]] = {}
        self._respond_missing_logged = False

    # -- loop-bound primitives (pytest runs one event loop per test; the server runs one loop) --

    def _ensure_loop(self) -> None:
        loop = asyncio.get_running_loop()
        if loop is not self._loop:
            self._loop = loop
            self._sem = None
            self._guards.clear()
            self._dirty.clear()

    def _semaphore(self) -> asyncio.Semaphore:
        size = max(1, get_settings().triage.max_concurrent)
        if self._sem is None or size != self._sem_size:
            self._sem = asyncio.Semaphore(size)
            self._sem_size = size
        return self._sem

    def _remember_signature(self, key: str, sig: tuple[Any, ...]) -> None:
        self._last_sig.pop(key, None)
        self._last_sig[key] = sig
        while len(self._last_sig) > _MAX_SIGNATURES:
            self._last_sig.pop(next(iter(self._last_sig)))

    def _busy(self, key: str) -> bool:
        return key in self._guards

    @asynccontextmanager
    async def _guard(self, key: str) -> AsyncIterator[None]:
        entry = self._guards.get(key)
        if entry is None:
            entry = self._guards[key] = [asyncio.Lock(), 0]
        entry[1] += 1
        try:
            async with entry[0]:
                yield
        finally:
            entry[1] -= 1
            if entry[1] <= 0 and self._guards.get(key) is entry:
                self._guards.pop(key, None)

    # -- public API --

    async def triage_alert(
        self, alert_id: str, *, tier: LLMTier | None = None, force: bool = False
    ) -> Alert | None:
        """Triage one alert and return the updated alert (None if it does not exist).

        ``force`` (API) bypasses ``auto_triage`` / ``min_severity_for_llm``; ``tier`` pins a single tier.
        """
        self._ensure_loop()
        async with self._guard(f"alert:{alert_id}"), self._semaphore():
            return await self._triage_alert(alert_id, tier=tier, force=force)

    async def triage_incident(
        self, incident_id: str, *, tier: LLMTier | None = None, force: bool = False
    ) -> Incident | None:
        self._ensure_loop()
        async with self._guard(f"incident:{incident_id}"), self._semaphore():
            return await self._triage_incident(incident_id, tier=tier, force=force, auto=False)

    async def handle_alert_created(self, alert: Alert) -> None:
        if not get_settings().triage.auto_triage:
            return
        self._ensure_loop()
        key = f"alert:{alert.id}"
        if self._busy(key):
            return
        async with self._guard(key), self._semaphore():
            await self._triage_alert(alert.id, tier=None, force=False, auto=True)

    async def handle_alert_escalated(self, alert: Alert) -> None:
        """Audit #74: the alert's severity went up after a merge: triage it again (a running triage re-runs once).

        Bounded: severity can only go up, so an alert is re-triaged at most a few times (no Denial-of-Wallet path).
        Alerts a human has handled (acknowledged / false positive / resolved) are not touched.
        """
        if not get_settings().triage.auto_triage:
            return
        self._ensure_loop()
        key = f"alert:{alert.id}"
        if self._busy(key):
            self._dirty.add(key)
            return
        async with self._guard(key):
            while True:
                self._dirty.discard(key)
                async with self._semaphore():
                    await self._triage_alert(alert.id, tier=None, force=False, auto=True, rerun=True)
                if key not in self._dirty:
                    break

    async def handle_incident_event(self, incident: Incident) -> None:
        if not get_settings().triage.auto_triage:
            return
        if incident.status in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE):
            return
        self._ensure_loop()
        key = f"incident:{incident.id}"
        if self._last_sig.get(key) == incident_signature(incident):
            return
        if self._busy(key):
            self._dirty.add(key)  # coalesce: the running triage re-runs once when it finishes
            return
        async with self._guard(key):
            while True:
                self._dirty.discard(key)
                async with self._semaphore():
                    await self._triage_incident(incident.id, tier=None, force=False, auto=True)
                if key not in self._dirty:
                    break

    # -- alerts --

    async def _triage_alert(
        self, alert_id: str, *, tier: LLMTier | None, force: bool, auto: bool = False, rerun: bool = False
    ) -> Alert | None:
        cfg = get_settings().triage
        async with session_scope() as session:
            row = await session.get(AlertRow, alert_id)
            if row is None:
                return None
            if rerun:
                if row.status not in _RERUN_OWNED:
                    return Alert.model_validate(row)  # a human decided: leave it
            elif auto and (row.triage is not None or row.status not in _TRIAGE_OWNED):
                return Alert.model_validate(row)
            status_at_start = AlertStatus(row.status)
            subject = alert_subject(row)
            ctx = await load_context(
                session, subject, select_alert_evidence(row.evidence_event_ids or [], cfg.max_evidence_events)
            )
            use_llm = force or wants_llm(subject.severity, cfg)
            if rerun and status_at_start == AlertStatus.TRIAGED:
                moved = await session.execute(
                    update(AlertRow)
                    .where(AlertRow.id == alert_id, AlertRow.status == AlertStatus.TRIAGED.value)
                    .values(status=AlertStatus.TRIAGING.value)
                    .execution_options(synchronize_session=False)
                )
                if _rowcount(moved) == 0:
                    await session.refresh(row)
                    return Alert.model_validate(row)  # a human changed it meanwhile
            if use_llm and ctx.evidence_ids and status_at_start == AlertStatus.NEW:
                # Never ``row.status = ...``: that UPDATE is unconditional and would overwrite a status an analyst
                # committed since the read above (the lost update).
                moved = await session.execute(
                    update(AlertRow)
                    .where(AlertRow.id == alert_id, AlertRow.status == AlertStatus.NEW.value)
                    .values(status=AlertStatus.TRIAGING.value)
                    .execution_options(synchronize_session=False)
                )
                if auto and _rowcount(moved) == 0:
                    # Someone changed the status meanwhile (e.g. marked it false_positive): the automatic run
                    # yields to the human and spends no LLM call on it.
                    await session.refresh(row)
                    return Alert.model_validate(row)

        record = await self._verdict(
            subject,
            ctx,
            tier=tier,
            use_llm=use_llm,
            template=TRIAGE_ALERT,
            purpose=LLMPurpose.TRIAGE,
            related={"alert_id": alert_id},
        )

        async with session_scope() as session:
            # One statement: the verdict is always stored; the status moves to triaged only if triage still owns
            # it (new / triaging), so a human decision made during the LLM call stays as it is.
            done = await session.execute(
                update(AlertRow)
                .where(AlertRow.id == alert_id)
                .values(
                    # A Core UPDATE skips the ORM before_flush sanitizer; the verdict can quote attacker text (#25).
                    triage=clean_json(record.model_dump(mode="json")),
                    status=case(
                        (AlertRow.status.in_([s.value for s in _TRIAGE_OWNED]), AlertStatus.TRIAGED.value),
                        else_=AlertRow.status,
                    ),
                )
                .execution_options(synchronize_session=False)
            )
            if _rowcount(done) == 0:
                return None
            row = await session.get(AlertRow, alert_id, populate_existing=True)
            if row is None:
                return None
            alert = Alert.model_validate(row)
        await bus.publish("alert.updated", alert)
        if alert.status == AlertStatus.FALSE_POSITIVE and status_at_start != AlertStatus.FALSE_POSITIVE:
            # Marked a false positive while this run was in flight: do not put a block / rate limit on the source
            # the analyst just cleared. (A forced re-triage of an alert that already was one proposes as before.)
            log.info("triage: alert %s marked false_positive during triage; proposals withheld", alert_id)
            return alert
        await self._propose_actions(
            record, ctx, alert_id=alert.id, incident_id=alert.incident_id, subject=subject
        )
        return alert

    # -- incidents --

    async def _triage_incident(
        self, incident_id: str, *, tier: LLMTier | None, force: bool, auto: bool
    ) -> Incident | None:
        cfg = get_settings().triage
        key = f"incident:{incident_id}"
        async with session_scope() as session:
            row = await session.get(IncidentRow, incident_id)
            if row is None:
                return None
            current = Incident.model_validate(row)
            sig = incident_signature(current)
            if auto and (
                self._last_sig.get(key) == sig
                or current.status in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE)
            ):
                return current
            alerts = list(
                (
                    await session.execute(
                        select(AlertRow)
                        .where(AlertRow.incident_id == incident_id)
                        .order_by(AlertRow.last_seen.desc())
                        .limit(_MAX_ALERTS_PER_INCIDENT)
                    )
                )
                .scalars()
                .all()
            )
            # Rule attribution only: row.actor_type may hold an earlier LLM tie-break (#62).
            classes = (
                await session.execute(
                    select(ActorSessionRow.classification).where(ActorSessionRow.incident_id == incident_id)
                )
            ).scalars()
            rule_actor = rule_actor_type(
                alerts,
                ai_score=row.ai_score,
                ai_threshold=get_settings().detection.ai_agent_threshold,
                session_classifications=[str(c) for c in classes if c],
            )
            subject = incident_subject(row, alerts, rule_actor=rule_actor)
            ctx = await load_context(
                session, subject, select_incident_evidence(alerts, cfg.max_evidence_events)
            )
            ctx.previous_verdict = previous_llm_verdict(row.triage)
            use_llm = force or wants_llm(subject.severity, cfg)

        record = await self._verdict(
            subject,
            ctx,
            tier=tier,
            use_llm=use_llm,
            template=TRIAGE_INCIDENT,
            purpose=LLMPurpose.INCIDENT,
            related={"incident_id": incident_id},
        )

        # Under the correlation lock so a concurrent recompute cannot overwrite the verdict summary.
        async with correlation_lock(), session_scope() as session:
            row = await session.get(IncidentRow, incident_id)
            if row is None:
                return None
            row.triage = record.model_dump(mode="json")
            row.summary = record.result.summary[:4000]
            # The LLM only breaks an "unknown" tie, and only towards ai_agent / automated_scanner (#62).
            llm_actor = llm_actor_tiebreak(record) if row.actor_type == ActorType.UNKNOWN else None
            if llm_actor is not None:
                row.actor_type = llm_actor
            await session.flush()
            incident = Incident.model_validate(row)
        self._remember_signature(key, sig)
        await bus.publish("incident.updated", incident)
        await self._propose_actions(record, ctx, alert_id=None, incident_id=incident.id, subject=subject)
        return incident

    # -- verdicts --

    def _rules_record(
        self, subject: TriageSubject, ctx: TriageContext, rejected: list[str] | None = None
    ) -> TriageRecord:
        return TriageRecord(
            result=rule_based_triage(subject, ctx.evidence_ids, ctx.source_ips),
            tier=TIER_RULES,
            model=None,
            prompt_version=RULES_PROMPT_VERSION,
            escalated=False,
            rejected_evidence_ids=list(dict.fromkeys(rejected or [])),
        )

    async def _verdict(
        self,
        subject: TriageSubject,
        ctx: TriageContext,
        *,
        tier: LLMTier | None,
        use_llm: bool,
        template: PromptTemplate,
        purpose: LLMPurpose,
        related: dict[str, str],
    ) -> TriageRecord:
        if not use_llm or not ctx.evidence_ids:
            # No evidence -> the model could not cite anything valid (requirements 7-5): rules only.
            return self._rules_record(subject, ctx)
        try:
            return await self._llm_verdict(
                subject, ctx, tier=tier, template=template, purpose=purpose, related=related
            )
        except Exception:
            log.exception("LLM triage failed for %s %s; using rule verdict", subject.kind, subject.id)
            return self._rules_record(subject, ctx)

    async def _llm_verdict(
        self,
        subject: TriageSubject,
        ctx: TriageContext,
        *,
        tier: LLMTier | None,
        template: PromptTemplate,
        purpose: LLMPurpose,
        related: dict[str, str],
    ) -> TriageRecord:
        settings = get_settings()
        gw = get_gateway()
        system = system_prompt(template, settings.llm.output_language)
        # Sized to the gateway's input cap (runtime overlay included) so the cap never cuts envelopes, the trailing
        # instructions or the retry note (#96).
        budget = gw.max_input_chars()
        built = (
            build_prompt(subject, ctx, max_chars=budget),
            build_prompt(subject, ctx, max_chars=budget, retry=True),
        )
        prompts = (built[0].text, built[1].text)
        # Only what the model was shown may be cited (#58): events left out for size are not valid evidence ids.
        shown_ids = built[0].shown_evidence_ids
        if built[0].omitted_events:
            log.info(
                "triage %s %s: %d evidence events did not fit the prompt budget",
                subject.kind,
                subject.id,
                built[0].omitted_events,
            )
        first_tier = LLMTier.DEEP if tier == LLMTier.DEEP else LLMTier.FAST
        rejected: list[str] = []

        first = await self._attempt(gw, first_tier, system, prompts, template, purpose, related, shown_ids)
        rejected += first.rejected
        if first.result is None:
            log.info(
                "triage %s %s: %s tier failed (%s); rule verdict",
                subject.kind,
                subject.id,
                first_tier,
                first.status,
            )
            return self._rules_record(subject, ctx, rejected)

        chosen, escalated = first, False
        if tier is None and should_escalate(first.result, subject.severity, settings.triage):
            escalated = True
            deep = await self._attempt(
                gw, LLMTier.DEEP, system, prompts, template, purpose, related, shown_ids
            )
            rejected += deep.rejected
            if deep.result is not None:
                chosen = deep
            else:
                log.info(
                    "triage %s %s: deep tier failed (%s); keeping fast verdict",
                    subject.kind,
                    subject.id,
                    deep.status,
                )
        assert chosen.result is not None
        return TriageRecord(
            result=chosen.result,
            tier=chosen.tier,
            model=chosen.model,
            provider=chosen.provider,
            prompt_version=template.ref,
            llm_call_id=chosen.call_id,
            escalated=escalated,
            rejected_evidence_ids=list(dict.fromkeys(rejected)),
        )

    async def _attempt(
        self,
        gw: LLMGateway,
        tier: LLMTier,
        system: str,
        prompts: tuple[str, str],
        template: PromptTemplate,
        purpose: LLMPurpose,
        related: dict[str, str],
        allowed_ids: list[str],
    ) -> _Attempt:
        """One tier: call, validate evidence ids, retry once (``prompts[1]`` carries the reminder) if none is valid."""
        rejected: list[str] = []
        for attempt in range(2):
            prompt = prompts[attempt]
            res = await gw.structured(
                StructuredRequest(
                    purpose=purpose,
                    tier=tier,
                    system=system,
                    user=prompt,
                    prompt_version=template.ref,
                    related=related,
                ),
                TriageResult,
            )
            if not res.ok or res.output is None:
                return _Attempt(None, str(tier), status=str(res.status), rejected=rejected)
            valid, bad = validate_evidence_ids(res.output.evidence_ids, allowed_ids)
            rejected += bad
            if valid:
                output = res.output.model_copy(update={"evidence_ids": valid})
                return _Attempt(output, str(tier), res.model, res.provider, res.call_id, "ok", rejected)
            log.info("triage: %s tier cited no valid evidence ids (attempt %d)", tier, attempt + 1)
        return _Attempt(None, str(tier), status="no_valid_evidence", rejected=rejected)

    # -- response proposals --

    async def _propose_actions(
        self,
        record: TriageRecord,
        ctx: TriageContext,
        *,
        alert_id: str | None,
        incident_id: str | None,
        subject: TriageSubject | None = None,
    ) -> None:
        actions = record.result.recommended_actions
        if not actions:
            return
        # The mock provider answers with the rule-based verdict (triage.fallback), so its proposals are rule
        # proposals, not LLM ones (#151): the UI must not label them "LLM 提案".
        proposer = ActionProposer.RULE if record_is_rule_based(record) else ActionProposer.LLM
        seen: set[tuple[str, str]] = set()
        evidence_ips = ctx.source_ips
        cfg = get_settings()
        campaigns = _campaign_ips(ctx.events)
        for act in actions:
            # Audit #217: with detector-assigned roles (attacker_ip / victim_ip) only the attacker is a target.
            permitted = role_filtered_targets(
                [act.target],
                evidence_ips,
                subject.attacker_ips if subject else (),
                subject.no_target_ips if subject else (),
            )
            target = permitted[0] if permitted else None
            if target is None:
                log.info(
                    "triage: dropping %s proposal; target not an evidenced source IP (or a victim)",
                    act.action_type,
                )
                continue
            # ADR-0012 / #210 (3): ranges that are detected and recorded but never get a proposal.
            if cfg.triage.no_proposal_cidrs and in_no_proposal_range(target, cfg.triage.no_proposal_cidrs):
                log.info(
                    "triage: %s proposal for %s withheld (triage.no_proposal_cidrs)", act.action_type, target
                )
                continue
            reason = act.reason
            action_type = act.action_type
            group = campaigns.get(target)
            # ADR-0012 S2 (#154): a block needs corroboration; without it the proposal is a rate limit. The same
            # rule for the LLM's recommendation and the rule verdict (this is their common entry).
            if action_type == ActionType.BLOCK_IP and cfg.triage.block_requires_corroboration:
                evidence = await corroborate(
                    ips=sorted(group[1]) if group else [target],
                    incident_id=incident_id,
                    window_hours=cfg.triage.corroboration_window_hours,
                    subject_tags=subject.tags if subject else (),
                    subject_entities=subject.entities if subject else None,
                    # Rule attribution only. The model's own actor_type is not evidence: the telemetry it read is
                    # attacker-written (AGENTS.md §2-1), so a prompt injection could otherwise corroborate a block.
                    # A rule-based record (fallback / mock) carries the rule verdict and still counts.
                    actor_types=[
                        subject.actor_type if subject else None,
                        record.result.actor_type if proposer == ActionProposer.RULE else None,
                    ],
                )
                if not evidence.ok:
                    action_type = ActionType.RATE_LIMIT
                    reason = append_note(
                        reason,
                        no_corroboration_note(cfg.llm.output_language, len(evidence.routes)),
                        _MAX_REASON_CHARS,
                    )
                    log.info("triage: block_ip for %s downgraded to rate_limit (no corroboration)", target)
                else:
                    log.debug("triage: block_ip for %s corroborated (%s)", target, evidence.basis)
            # ADR-0008 C (#24): an actor rotating addresses inside its prefix gets one proposal for the prefix,
            # derived here from the evidence (never from model text) and never auto-approved by respond.
            if (
                action_type in _GATE_NETWORK_ACTIONS
                and group
                and len(group[1]) >= cfg.triage.campaign_min_ips
            ):
                target = group[0]
                reason = f"{reason} [campaign: {len(group[1])} addresses in {target}]"
                if cfg.triage.no_proposal_cidrs and in_no_proposal_range(
                    target, cfg.triage.no_proposal_cidrs
                ):
                    continue
            if (action_type, target) in seen:
                continue
            seen.add((action_type, target))
            proposal = ActionProposal(
                action_type=action_type,
                target=target,
                reason=reason[:_MAX_REASON_CHARS],
                ttl_minutes=act.ttl_minutes,
                incident_id=incident_id,
                alert_id=alert_id,
                proposed_by=proposer,
            )
            try:
                await respond_service.propose_action(proposal)
            except NotImplementedError:
                if not self._respond_missing_logged:
                    log.warning("respond module not implemented yet; triage action proposals are skipped")
                    self._respond_missing_logged = True
                return
            except Exception:
                log.exception("propose_action failed for %s %s", act.action_type, target)


_GATE_NETWORK_ACTIONS = frozenset(
    {ActionType.BLOCK_IP, ActionType.RATE_LIMIT, ActionType.TARPIT, ActionType.DECEIVE}
)


def _campaign_ips(events: list[Event]) -> dict[str, tuple[str, set[str]]]:
    """Evidence source IP -> (its campaign's prefix, the campaign's evidenced addresses). ADR-0008 C."""
    cfg = get_settings().detection
    members: dict[str, set[str]] = {}
    for e in events:
        if e.campaign_id and e.source_ip:
            members.setdefault(e.campaign_id, set()).add(e.source_ip)
    out: dict[str, tuple[str, set[str]]] = {}
    for ips in members.values():
        for ip in ips:
            prefix = campaign_prefix(ip, cfg.campaign_prefix_v4, cfg.campaign_prefix_v6)
            if prefix:
                out[ip] = (prefix, ips)
    return out


# Audit #67: alerts younger than this are left to the bus handler (the sweep must not race it); a ``triaging``
# alert older than _STUCK_AFTER without a verdict was abandoned (crash / restart mid-call).
_SWEEP_MIN_AGE = timedelta(seconds=60)
_STUCK_AFTER = timedelta(minutes=10)
# Older leftovers (left while auto_triage was off, or from before the upgrade) are not swept: triaging a backlog of
# days at 20 a minute would spend the daily LLM budget and starve live triage (the #61 failure mode).
_SWEEP_MAX_AGE = timedelta(hours=24)
_SEVERITY_ORDER = case(
    {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}, value=AlertRow.severity, else_=0
)


async def triage_backlog() -> tuple[int, datetime | None]:
    """Alerts waiting for a verdict and the creation time of the oldest (for /system/info)."""
    async with session_scope() as session:
        count, oldest = (
            await session.execute(
                select(func.count(), func.min(AlertRow.created_at)).where(
                    AlertRow.triage.is_(None), AlertRow.status.in_([s.value for s in _TRIAGE_OWNED])
                )
            )
        ).one()
    return int(count or 0), oldest


async def sweep_untriaged(limit: int | None = None) -> int:
    """Triage alerts left without a verdict, most severe first; returns how many were handled (audit #67).

    Goes through the same guard / semaphore as the bus handler, so an alert already being triaged is skipped,
    and the auto path re-checks ``triage IS NULL`` under the guard, so none is triaged twice.
    """
    cfg = get_settings().triage
    cap = cfg.sweep_max_per_run if limit is None else limit
    if cap <= 0 or not cfg.auto_triage:
        return 0
    now = utcnow()
    async with session_scope() as session:
        ids = (
            (
                await session.execute(
                    select(AlertRow.id)
                    .where(
                        AlertRow.triage.is_(None),
                        AlertRow.created_at >= now - _SWEEP_MAX_AGE,
                        or_(
                            (AlertRow.status == AlertStatus.NEW.value)
                            & (AlertRow.created_at <= now - _SWEEP_MIN_AGE),
                            (AlertRow.status == AlertStatus.TRIAGING.value)
                            & (AlertRow.updated_at <= now - _STUCK_AFTER),
                        ),
                    )
                    .order_by(_SEVERITY_ORDER.desc(), AlertRow.created_at.asc())
                    .limit(cap)
                )
            )
            .scalars()
            .all()
        )
    svc = get_triage_service()
    svc._ensure_loop()
    done = 0
    for alert_id in ids:
        key = f"alert:{alert_id}"
        if svc._busy(key):
            continue
        async with svc._guard(key), svc._semaphore():
            await svc._triage_alert(alert_id, tier=None, force=False, auto=True)
        done += 1
    if done:
        log.info("triage sweep: handled %d alert(s) left without a verdict", done)
    return done


@periodic(
    "triage.sweep",
    lambda s: s.triage.sweep_interval_seconds,
    initial_delay=30.0,
    enabled=lambda s: s.triage.auto_triage and s.triage.sweep_max_per_run > 0,
)
async def _sweep_job() -> None:
    await sweep_untriaged()


_service: TriageService | None = None


def get_triage_service() -> TriageService:
    global _service
    if _service is None:
        _service = TriageService()
    return _service


async def _on_alert_created(alert: Alert) -> None:
    await get_triage_service().handle_alert_created(alert)


async def _on_alert_escalated(alert: Alert) -> None:
    await get_triage_service().handle_alert_escalated(alert)


async def _on_incident(incident: Incident) -> None:
    await get_triage_service().handle_incident_event(incident)


@on_startup
async def _subscribe() -> None:
    bus.subscribe("alert.created", _on_alert_created)
    bus.subscribe("alert.escalated", _on_alert_escalated)
    bus.subscribe("incident.created", _on_incident)
    bus.subscribe("incident.updated", _on_incident)
