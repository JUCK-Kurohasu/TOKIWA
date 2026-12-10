"""Response action service. OWNER: respond module.

Public API used by other modules (keep signatures stable):

- ``propose_action(proposal) -> ResponseAction | None``  create a proposal (deduplicated); may auto-approve
  only when policy allows (``response.auto_approve_enabled`` + type allow-list). Returns None if rejected by
  validation (e.g. protected CIDR, invalid target).

Lifecycle::

    proposed --approve--> approved --executor ok--> active --(expires_at)--> expired
        |                     |                       \\--revert--> reverted
        \\--reject--> rejected  \\--executor error--> failed
    (one-shot notify/webhook: approved --executor ok--> expired, result.one_shot = true)

Safety invariant (FR-12): :func:`_execute` is the only caller of ``Executor.apply`` and it refuses to run
unless the stored row is ``approved`` with ``approved_by`` / ``approved_at`` set. The only code that moves a
row to ``approved`` is :func:`approve_action`, reached from a human (API, analyst role) or from
:func:`create_proposal` when :func:`tokiwa.respond.policy.auto_approve_allowed` is true
(``approved_by="policy"``). Tests in ``tests/respond/test_safety.py`` enforce this, including an AST check.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import weakref
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update

from tokiwa.audit import record_audit
from tokiwa.bus import bus
from tokiwa.config import ResponseSettings, get_settings
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.models.response_suppression import ResponseSuppressionRow
from tokiwa.db.session import session_scope
from tokiwa.respond import insight, suppress
from tokiwa.respond.executors import ExecutionRequest, ExecutorError, get_executor
from tokiwa.respond.policy import auto_approve_allowed, refused_by_settings
from tokiwa.respond.suppress import ActionSuppressed
from tokiwa.respond.validate import (
    GATE_ACTIONS,
    NETWORK_ACTIONS,
    ONE_SHOT_ACTIONS,
    ActionValidationError,
    ValidatedAction,
    protected_asset_networks,
    shared_network,
    validate_action,
)
from tokiwa.runtime import on_startup
from tokiwa.schemas.common import Page
from tokiwa.schemas.response import ActionProposal, ActionProposer, ActionStatus, ResponseAction
from tokiwa.schemas.suppressions import SuppressOptions
from tokiwa.schemas.triage import ActionType
from tokiwa.util import new_id, utcnow

log = logging.getLogger(__name__)

POLICY_ACTOR = "policy"
EXPIRY_ACTOR = "system:expiry"
SETTINGS_ACTOR = "system:settings"
OPEN_STATUSES = (ActionStatus.PROPOSED.value, ActionStatus.APPROVED.value, ActionStatus.ACTIVE.value)
MAX_REASON_CHARS = 8000
# Audit #130: later proposals for an approved / active action are kept as notes, never merged into its reason.
MAX_NOTES = 50
MAX_NOTE_CHARS = 2000
MAX_AUDIT_REASON_CHARS = 1000
# Audit #40: evidence labels set at ingest (tokiwa.api.routes.ingest.LABEL_TRUST / TRUST_LOW).
TRUST_LABEL = "ingest.trust"
TRUST_LOW = "low"
# Proposers that are not a person: their proposals are dropped when the evidence is only low-trust.
AUTOMATED_PROPOSERS = frozenset({ActionProposer.RULE, ActionProposer.LLM, ActionProposer.POLICY})

__all__ = [
    "ActionExecutionError",
    "ActionNotFound",
    "ActionStateError",
    "ActionSuppressed",
    "ActionValidationError",
    "LowTrustEvidence",
    "UnsupportedLlmTarget",
    "approve_action",
    "create_proposal",
    "expire_due_actions",
    "get_action",
    "list_actions",
    "propose_action",
    "reject_action",
    "revert_action",
    "revoke_disallowed_actions",
]


class ActionNotFound(LookupError):
    pass


class LowTrustEvidence(Exception):
    """An automated proposal rests only on ``ingest.trust=low`` events; it was not stored (audit #40)."""

    def __init__(self, action_type: str, target: str, alerts: list[str]) -> None:
        super().__init__(
            f"{action_type} {target}: every evidence event is low-trust (alerts {', '.join(alerts)})"
        )
        self.action_type = action_type
        self.target = target
        self.alerts = alerts


class UnsupportedLlmTarget(Exception):
    """An LLM network proposal in a multi-source incident names an address no alert of it evidences (issue #194).

    The incident merged alerts of several source IPs, and none of the alerts that originate from the target
    (or from an address inside the target prefix) has evidence events from there. The proposal was not stored.
    """

    def __init__(self, action_type: str, target: str, incident_id: str, source_ips: list[str]) -> None:
        super().__init__(
            f"{action_type} {target}: not evidenced by any alert of incident {incident_id} "
            f"(source IPs {', '.join(source_ips[:20])})"
        )
        self.action_type = action_type
        self.target = target
        self.incident_id = incident_id
        self.source_ips = source_ips


class ActionStateError(RuntimeError):
    """The requested transition is not allowed from the current status (HTTP 409)."""


class ActionExecutionError(RuntimeError):
    """An executor failed during revert (HTTP 502). The message is safe to show."""


# One lock per event loop: serializes propose (dedup check + insert) inside this process.
_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()


def _propose_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _locks.get(loop)
    if lock is None:
        lock = _locks[loop] = asyncio.Lock()
    return lock


def _schema(row: ResponseActionRow) -> ResponseAction:
    return ResponseAction.model_validate(row)


def _clean_reason(reason: str) -> str:
    return reason.strip()[:MAX_REASON_CHARS]


def _append_reason(existing: str, new: str) -> str:
    if not new or new in existing:
        return existing
    combined = f"{existing}\n---\n{new}" if existing else new
    return combined[:MAX_REASON_CHARS]


def _add_note(
    row: ResponseActionRow, *, reason: str, proposer: str, who: str, v: ValidatedAction, now: datetime
) -> bool:
    """Record a later proposal on an approved / active row without touching what was approved (audit #130).

    Bounded (every alert from an attacker merges here): identical reasons are skipped, at most ``MAX_NOTES``
    (newest kept), each reason capped at ``MAX_NOTE_CHARS``. Returns True when a note was added.
    """
    notes = list(row.notes or [])
    text = reason[:MAX_NOTE_CHARS]
    if text and (text == row.reason or any(n.get("reason") == text for n in notes)):
        return False
    notes.append(
        {
            "at": now.isoformat(),
            "proposed_by": proposer,
            "by": who[:64],
            "reason": text,
            "incident_id": v.incident_id,
            "alert_id": v.alert_id,
        }
    )
    row.notes = notes[-MAX_NOTES:]
    return True


# ---------------------------------------------------------------- propose


async def propose_action(proposal: ActionProposal) -> ResponseAction | None:
    """Create (or merge into) a proposal. Returns None when validation rejects it or a human suppressed it."""
    try:
        return await create_proposal(proposal)
    except ActionSuppressed as exc:
        log.info("response proposal suppressed (%s %r): %s", proposal.action_type, proposal.target, exc)
        await suppress.note_dropped(exc, actor=proposal.proposed_by.value)
        return None
    except LowTrustEvidence as exc:
        log.warning("response proposal dropped (%s %r): %s", proposal.action_type, proposal.target, exc)
        await record_audit(
            proposal.proposed_by.value,
            "response.propose_dropped_low_trust",
            target=proposal.target[:256],
            details={"action_type": proposal.action_type.value, "alerts": exc.alerts[:20]},
        )
        return None
    except UnsupportedLlmTarget as exc:
        log.warning("response proposal dropped (%s %r): %s", proposal.action_type, proposal.target, exc)
        await record_audit(
            proposal.proposed_by.value,
            "response.propose_dropped_unsupported_target",
            target=proposal.target[:256],
            details={
                "action_type": proposal.action_type.value,
                "incident_id": exc.incident_id,
                "source_ips": exc.source_ips[:20],
            },
        )
        return None
    except ActionValidationError as exc:
        log.info("response proposal rejected (%s %r): %s", proposal.action_type, proposal.target, exc)
        await record_audit(
            proposal.proposed_by.value,
            "response.propose_rejected",
            target=proposal.target[:256],
            details={"action_type": proposal.action_type.value, "error": str(exc)},
        )
        return None


async def create_proposal(proposal: ActionProposal, *, actor: str | None = None) -> ResponseAction:
    """Validate and store a proposal. Raises :class:`ActionValidationError` (used by the API for 422).

    A matching suppression (audit #63) drops automated proposals (:class:`ActionSuppressed`, handled by
    :func:`propose_action`) and forbids auto-approval for everything else.

    Everything that needs a query (evidence, impact estimate, earlier blocks ...) is collected *before* the propose
    lock; inside it only the suppression / duplicate check and the insert run. Whether policy will auto-approve is
    decided there, once ``hold`` is known, because it decides the TTL: an auto-approved proposal keeps its base TTL
    (a person never saw an escalated one, audit #129).
    """
    cfg = get_settings()
    settings = cfg.response
    lang = insight.lang_of(cfg.llm.output_language)
    v = validate_action(
        proposal.action_type,
        proposal.target,
        proposal.params,
        proposal.ttl_minutes,
        incident_id=proposal.incident_id,
        alert_id=proposal.alert_id,
        settings=settings,
        protected_assets=await protected_asset_networks(),  # audit #217
    )
    who = actor or proposal.proposed_by.value
    reason = _clean_reason(proposal.reason)
    evidence = await _evidence(v.alert_id, v.incident_id)
    # Audit #40: gate.* / deception.* events from a token without the gate scope can carry any source IP. An
    # automated proposal founded only on them is not stored; a person may still propose (and must approve).
    low_trust = await _low_trust_basis(v.alert_id, v.incident_id, evidence)
    if low_trust and proposal.proposed_by in AUTOMATED_PROPOSERS:
        raise LowTrustEvidence(v.action_type.value, v.target, low_trust)
    # Issue #194 (2): in an incident that merged several source IPs, a model-proposed network target must be one
    # of the incident's own evidenced sources (or a prefix containing one), not just any address in its text.
    if proposal.proposed_by is ActionProposer.LLM and v.action_type in NETWORK_ACTIONS:
        unsupported = await _unsupported_llm_target(v)
        if unsupported is not None:
            raise UnsupportedLlmTarget(v.action_type.value, v.target, *unsupported)
    # Audit #23: a target many people share (CGNAT, corporate NAT, an internal proxy) waits for a human.
    shared = shared_network(v.target, settings) if v.action_type in NETWORK_ACTIONS else None
    now = utcnow()
    facts = await _target_facts(v, evidence, settings, lang, now)
    # Why auto-approval is withheld, if it is (first match wins; one audit entry is written for it below).
    auto_type = auto_approve_allowed(v.action_type, settings)
    blocker: tuple[str, dict[str, Any]] | None = None
    if auto_type:
        blocker = await _auto_approve_blocker(
            v, shared, low_trust, facts, evidence, proposal.proposed_by, settings
        )
    async with _propose_lock(), session_scope() as session:
        # Same transaction as the dedup below, so a concurrent reject / revert is seen by both or neither.
        hold = await suppress.find_suppression(session, v.action_type.value, v.target, now)
        if hold is not None and suppress.drops(hold, proposal.proposed_by):
            raise ActionSuppressed(hold.id, v.action_type.value, v.target)  # rolled back; audited by caller
        if hold is not None:
            hold.hits = (hold.hits or 0) + 1
            hold.last_hit_at = now
        existing = (
            await session.execute(
                select(ResponseActionRow)
                .where(
                    ResponseActionRow.action_type == v.action_type.value,
                    ResponseActionRow.target == v.target,
                    ResponseActionRow.status.in_(OPEN_STATUSES),
                )
                .order_by(ResponseActionRow.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            noted = False
            extended: dict[str, Any] | None = None
            if existing.status == ActionStatus.PROPOSED.value:
                existing.reason = _append_reason(existing.reason, reason)
                existing.incident_id = existing.incident_id or v.incident_id
                existing.alert_id = existing.alert_id or v.alert_id
            else:
                # Approved / active: what the approver saw stays as it was (audit #130).
                noted = _add_note(
                    existing, reason=reason, proposer=proposal.proposed_by.value, who=who, v=v, now=now
                )
                extended = _extend_active(existing, v, settings, now)  # audit #129 (a); opt-in
            existing.updated_at = now
            await record_audit(
                who,
                "response.propose_duplicate",
                target=existing.id,
                details={"action_type": v.action_type.value, "target": v.target, "noted": noted},
                session=session,
            )
            if extended is not None:
                await record_audit(
                    who, "response.extend", target=existing.id, details=extended, session=session
                )
            merged = _schema(existing)
            created = None
        else:
            will_auto = auto_type and hold is None and blocker is None
            ttl_minutes, ttl_info = _decide_ttl(v, facts, will_auto, proposal, settings, lang)
            reason_out = _clean_reason("\n".join([reason, *facts.reason_lines, *ttl_info["reason_lines"]]))
            result = _initial_result(
                (*v.notes, *facts.notes, *ttl_info["notes"]),
                hold,
                shared,
                {**facts.extras, **ttl_info["extras"]},
            )
            row = ResponseActionRow(
                id=new_id(),
                created_at=now,
                updated_at=now,
                action_type=v.action_type.value,
                target=v.target,
                params=dict(v.params),
                reason=reason_out,
                proposed_by=proposal.proposed_by.value,
                # The person behind an API proposal (rule / llm / policy have none). Audit #130.
                proposed_by_user=actor[:64]
                if actor and proposal.proposed_by is ActionProposer.USER
                else None,
                incident_id=v.incident_id,
                alert_id=v.alert_id,
                status=ActionStatus.PROPOSED.value,
                reversible=v.reversible,
                ttl_minutes=ttl_minutes,
                result=result,
            )
            session.add(row)
            await record_audit(
                who,
                "response.propose",
                target=row.id,
                details={
                    "action_type": v.action_type.value,
                    "target": v.target,
                    "proposed_by": proposal.proposed_by.value,
                    "ttl_minutes": ttl_minutes,
                    "flags": list(result.get("flags", [])),
                },
                session=session,
            )
            created = _schema(row)
            merged = None
    if created is None:
        assert merged is not None
        await bus.publish("action.updated", merged)
        return merged
    await bus.publish("action.proposed", created)
    # The guard is spelled out here (and not via ``auto_type``): tests/respond/test_respond_safety.py checks it.
    if auto_approve_allowed(v.action_type, settings) and hold is None:
        if blocker is not None:
            code, details = blocker
            await record_audit(
                POLICY_ACTOR,
                "response.auto_approve_withheld",
                target=created.id,
                details={"reason": code, **details},
            )
            return created
        log.info("auto-approving %s %s by policy", v.action_type.value, v.target)
        return await approve_action(created.id, actor=POLICY_ACTOR)
    if hold is not None and auto_type:
        await record_audit(
            POLICY_ACTOR,
            "response.auto_approve_suppressed",
            target=created.id,
            details={"suppression_id": hold.id, "mode": hold.mode},
        )
    return created


@dataclass
class _TargetFacts:
    """What was found out about the target of a network proposal (audit #129 / #186 / #187 / #202)."""

    reason_lines: list[str]
    notes: list[str]
    extras: dict[str, Any]
    impact: dict[str, Any] | None = None
    prior_blocks: int = 0


_Evidence = tuple[list[tuple[str, str, dict[str, Any] | None, list[str]]], dict[str, dict[str, Any]]]


async def _target_facts(
    v: ValidatedAction, evidence: _Evidence, settings: ResponseSettings, lang: str, now: datetime
) -> _TargetFacts:
    facts = _TargetFacts(reason_lines=[], notes=[], extras={})
    if v.action_type not in NETWORK_ACTIONS:
        return facts
    flags: list[str] = []
    events = evidence[1]
    xff = insight.xff_summary(events, v.target)
    if xff is not None:  # audit #186 (B)
        flags.append("xff_derived")
        facts.extras["xff_derived"] = True
        facts.extras["xff"] = xff
        text = insight.describe("xff", lang, x=xff)
        facts.reason_lines.append(f"[{text}]")
        facts.notes.append(text)
    if v.action_type in GATE_ACTIONS:  # audit #202
        cov = await insight.gate_coverage(v.target, settings, now)
        if cov is not None:
            facts.extras["gate_coverage"] = cov
            if cov["non_gate_datasets"]:
                flags.append("non_gate_path")
                facts.notes.append(insight.describe("non_gate", lang, datasets=cov["non_gate_datasets"]))
    sess_ids, uas = insight.evidence_session_ids_and_uas(events, v.target)
    impact = await insight.impact_estimate(  # audit #187 (B)
        v.target, settings, now, evidence_session_ids=sess_ids, evidence_user_agents=uas
    )
    if impact is not None:
        facts.impact = impact
        facts.extras["impact_estimate"] = impact
        if impact["exceeded"]:
            flags.append("high_impact")
            text = insight.describe("impact", lang, estimate=impact)
            facts.reason_lines.append(f"[{text}]")
            facts.notes.append(text)
    if settings.ttl_escalation_enabled and v.ttl_minutes:  # audit #129 (b)
        facts.prior_blocks = await insight.count_prior_blocks(
            v.action_type.value, v.target, now, settings.ttl_escalation_lookback_days
        )
    if flags:
        facts.extras["flags"] = flags
    return facts


def _decide_ttl(
    v: ValidatedAction,
    facts: _TargetFacts,
    will_auto: bool,
    proposal: ActionProposal,
    settings: ResponseSettings,
    lang: str,
) -> tuple[int | None, dict[str, Any]]:
    """The TTL stored with the proposal and its record (``ttl_escalation``), audit #129 (b).

    Escalation never touches: auto-approved proposals (base TTL), a TTL a person chose explicitly, proposals for
    first-time targets, one-shot / non-network actions.
    """
    info: dict[str, Any] = {"reason_lines": [], "notes": [], "extras": {}}
    base = v.ttl_minutes
    if base is None or v.action_type not in NETWORK_ACTIONS or not settings.ttl_escalation_enabled:
        return base, info
    n = facts.prior_blocks + 1
    record: dict[str, Any] = {
        "nth_block": n,
        "prior_blocks": facts.prior_blocks,
        "base_ttl_minutes": base,
        "lookback_days": settings.ttl_escalation_lookback_days,
        "applied": False,
    }
    info["extras"]["ttl_escalation"] = record
    if facts.prior_blocks < 1:
        return base, info
    ttl, step = insight.escalated_ttl(facts.prior_blocks, base, settings)
    record["step_minutes"] = step
    text: str | None = None
    if will_auto:
        record["skipped"] = "auto_approved"
        text = insight.describe("ttl_auto", lang, n=n, ttl=base)
    elif proposal.proposed_by is ActionProposer.USER and proposal.ttl_minutes is not None:
        record["skipped"] = "explicit_ttl"
    elif ttl <= base:
        record["skipped"] = "not_longer"
    else:
        record["applied"] = True
        record["ttl_minutes"] = ttl
        text = insight.describe(
            "ttl", lang, n=n, ttl=ttl, step=step, days=settings.ttl_escalation_lookback_days
        )
        base = ttl
    if text:
        info["reason_lines"].append(f"[{text}]")
        info["notes"].append(text)
    return base, info


async def _auto_approve_blocker(
    v: ValidatedAction,
    shared: str | None,
    low_trust: list[str],
    facts: _TargetFacts,
    evidence: _Evidence,
    proposer: ActionProposer,
    settings: ResponseSettings,
) -> tuple[str, dict[str, Any]] | None:
    """The first reason policy must not auto-approve (None: nothing in the way). Order is part of the contract.

    New reasons are appended: the reason an existing audit entry / UI shows must not change under it.
    """
    if shared is not None:
        return "shared_address", {"shared_cidr": shared}
    if v.action_type in NETWORK_ACTIONS and _is_range(v.target):
        # ADR-0008 C: a prefix (e.g. a campaign's /24 or /64) can contain uninvolved users; a human decides.
        return "range_target", {"target": v.target}
    if low_trust:  # only a person's proposal gets here: it still waits for a person's approval
        return "low_trust_evidence", {"alerts": low_trust[:20]}
    weak = await _weak_deception_basis(v.alert_id, v.incident_id, evidence)
    if weak:
        # Audit #133: a passive / browser-induced canary trip can be caused by a third party (an <img> on
        # their page makes any visitor's browser "trip" the decoy). Rule triage no longer proposes blocks from
        # such trips, but an LLM verdict still might - so policy never auto-approves on that evidence alone.
        return "weak_deception_evidence", {"alerts": weak}
    if facts.impact is not None and facts.impact["exceeded"]:
        # Audit #187: an address with many sessions / agents / logged-in users is probably shared (public VPN, Tor
        # exit, cloud NAT) although it is not in shared_cidrs.
        return "high_impact", {
            "exceeded": facts.impact["exceeded"],
            "other_sessions": facts.impact["other_sessions"],
            "other_user_agents": facts.impact["other_user_agents"],
            "login_users": facts.impact["login_users"],
        }
    if proposer is ActionProposer.LLM and not settings.auto_approve_llm_proposals:
        # Issue #194 (3): model output rests on attacker-influenced telemetry; a person decides unless the operator
        # opted in with response.auto_approve_llm_proposals.
        return "llm_proposal", {"proposed_by": proposer.value}
    return None


def _extend_active(
    row: ResponseActionRow, v: ValidatedAction, settings: ResponseSettings, now: datetime
) -> dict[str, Any] | None:
    """Audit #129 (a), opt-in: new evidence for an active Gate action pushes its expiry out. Returns the audit details.

    The expiry becomes at least ``now + default_ttl_minutes`` (a sliding window, not an addition per alert) and never
    passes ``executed_at + max_ttl_minutes``. "New" = an alert / incident this action has not seen yet. nftables_block
    is left alone: its kernel element has its own timeout and re-applying it is not this function's job.
    """
    if (
        not settings.extend_on_evidence
        or row.status != ActionStatus.ACTIVE.value
        or v.action_type not in GATE_ACTIONS
        or row.expires_at is None
        or row.executed_at is None
        or row.expires_at <= now
    ):
        return None
    ref = v.alert_id or v.incident_id
    result = dict(row.result or {})
    seen: list[str] = list(result.get("extension_refs") or [])
    if ref is None or ref in seen or ref in (row.alert_id, row.incident_id):
        return None
    seen.append(ref)
    cap = row.executed_at + timedelta(minutes=settings.max_ttl_minutes)
    new_expiry = min(max(row.expires_at, now + timedelta(minutes=settings.default_ttl_minutes)), cap)
    result["extension_refs"] = seen[-200:]
    if new_expiry <= row.expires_at:
        row.result = result  # remembered, so the same evidence is not counted again
        return None
    old = row.expires_at
    row.expires_at = new_expiry
    history = list(result.get("extensions") or [])
    history.append({"at": now.isoformat(), "ref": ref, "from": old.isoformat(), "to": new_expiry.isoformat()})
    result["extensions"] = history[-20:]
    row.result = result
    return {
        "ref": ref,
        "from": old.isoformat(),
        "to": new_expiry.isoformat(),
        "capped": new_expiry == cap,
        "action_type": row.action_type,
        "target": row.target,
    }


_WEAK_DECEPTION_PROVENANCE = frozenset({"passive", "induced"})


async def _evidence(
    alert_id: str | None, incident_id: str | None
) -> tuple[list[tuple[str, str, dict[str, Any] | None, list[str]]], dict[str, dict[str, Any]]]:
    """The proposal's alerts (its alert, or every alert of its incident) and their stored evidence events.

    Returns ``(alerts, events)``: ``alerts`` = ``[(id, detector, details, evidence_ids)]`` (at most 500, evidence
    ids capped at 200 per alert), ``events`` = ``{event id: stored Event JSON}`` for the ids that still exist.
    """
    from tokiwa.db.models.detection import AlertRow
    from tokiwa.db.models.telemetry import EventRow

    if alert_id is None and incident_id is None:
        return [], {}
    async with session_scope() as session:
        stmt = select(AlertRow.id, AlertRow.detector, AlertRow.details, AlertRow.evidence_event_ids)
        stmt = (
            stmt.where(AlertRow.id == alert_id)
            if alert_id
            else stmt.where(AlertRow.incident_id == incident_id)
        )
        rows = [
            (str(aid), str(detector), details, [str(i) for i in (evidence or [])][:200])
            for aid, detector, details, evidence in (await session.execute(stmt.limit(500))).all()
        ]
        wanted = {i for *_, ids in rows for i in ids}
        events: dict[str, dict[str, Any]] = {}
        if wanted:
            found = await session.execute(select(EventRow.id, EventRow.data).where(EventRow.id.in_(wanted)))
            events = {str(eid): data for eid, data in found.all() if isinstance(data, dict)}
    return rows, events


async def _weak_deception_basis(
    alert_id: str | None, incident_id: str | None, evidence: Any = None
) -> list[str]:
    """Alert ids, if the proposal rests *only* on evidence a third party can trigger (else ``[]``).

    The evidence is the proposal's alert, or every alert of its incident. An alert is "weak" when it is a
    ``deception.*`` trip graded passive / induced, or when **every** one of its evidence events looks
    browser-induced (cross-site / sub-resource / foreign Referer, :func:`tokiwa.deception.provenance.induced_by`):
    an ``<img src="https://victim-site/.env">`` on a third-party page also raises ``web.sensitive_file_probe``
    for the visitor. Any other alert means the action is not founded on such evidence alone.

    This only withholds *auto*-approval. A client can send ``Sec-Fetch-Site: cross-site`` itself, so it must never
    lower severity or drop the proposal - a human still decides.
    """
    from tokiwa.deception.provenance import induced_by
    from tokiwa.schemas.events import Event

    rows, events = evidence if evidence is not None else await _evidence(alert_id, incident_id)
    if not rows:
        return []
    for _aid, detector, details, ids in rows:
        provenance = (details or {}).get("provenance")
        if detector.startswith("deception.") and provenance in _WEAK_DECEPTION_PROVENANCE:
            continue
        if not ids:
            return []
        for eid in ids:
            data = events.get(eid)
            try:
                if data is None or not induced_by(Event.model_validate(data)):
                    return []
            except Exception:  # a malformed stored event is not evidence of anything
                log.debug("could not re-read event %s for provenance", eid, exc_info=True)
                return []
    return [r[0] for r in rows]


async def _low_trust_basis(alert_id: str | None, incident_id: str | None, evidence: Any = None) -> list[str]:
    """Alert ids, if **every** evidence event of the proposal's alerts is ``ingest.trust=low`` (else ``[]``).

    ``ingest.trust=low`` marks ``gate.*`` / ``deception.*`` events sent with a token that lacks the ``gate`` scope
    (:mod:`tokiwa.api.routes.ingest`): anyone holding an ordinary ingest token can write them with any source IP
    (audit #40). An alert without evidence, or whose evidence is gone, is not called low-trust.

    A proposal without ``alert_id`` / ``incident_id`` is not checked. The only automated producer, triage
    (``TriageService._propose_actions``), always passes one of them; keep it that way for any new producer.
    End to end: tests/api/test_framing_end_to_end.py.
    """
    rows, events = evidence if evidence is not None else await _evidence(alert_id, incident_id)
    if not rows:
        return []
    for *_, ids in rows:
        if not ids:
            return []
        for eid in ids:
            labels = (events.get(eid) or {}).get("labels") or {}
            if labels.get(TRUST_LABEL) != TRUST_LOW:
                return []
    return [r[0] for r in rows]


def _canon_ip(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """An address as ``ipaddress`` object (IPv4-mapped IPv6 folded to IPv4); None when it is not an IP."""
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


async def _unsupported_llm_target(v: ValidatedAction) -> tuple[str, list[str]] | None:
    """``(incident_id, source IPs)`` when an LLM network target is not evidenced by its multi-source incident.

    Only an incident-level proposal (``incident_id`` without ``alert_id``) in a multi-source incident (its alerts have
    more than one distinct ``source_ip``) is checked; a single-source incident, an alert-scoped proposal and one without
    an incident are left as they were. The
    target (an IP, or a prefix such as a campaign's /24 or /64) is supported when at least one alert of the incident
    has a ``source_ip`` inside it **and** stored evidence events that really originate from that address. Alerts
    with no evidence, or whose evidence is gone, support nothing (fail closed). At most 500 alerts / 200 evidence
    ids per alert are read, like :func:`_evidence`; TODO(verify): a larger incident can therefore drop a legitimate
    proposal (fails closed), tune the caps if that is seen in practice.
    """
    from tokiwa.db.models.detection import AlertRow
    from tokiwa.db.models.telemetry import EventRow

    try:
        net = ipaddress.ip_network(v.target, strict=False)
    except ValueError:
        return None  # validate_action only lets IPs / CIDRs through for network actions
    if v.alert_id is not None or not v.incident_id:
        # An alert-scoped proposal (triage's alert-level call) is founded on that one alert's own evidence, which is
        # also all the model saw; the merged multi-IP context only exists for an incident-level proposal.
        # TODO(verify): confirm no producer sends alert_id with a target taken from the wider incident.
        return None
    incident_id = v.incident_id
    async with session_scope() as session:
        alerts = (
            await session.execute(
                select(AlertRow.source_ip, AlertRow.evidence_event_ids)
                .where(AlertRow.incident_id == incident_id)
                .limit(500)
            )
        ).all()
        sources = {ip for ip in (_canon_ip(a[0]) for a in alerts) if ip is not None}
        if len(sources) <= 1:
            return None
        # alert source IP (inside the target) -> its evidence event ids
        candidates: dict[ipaddress.IPv4Address | ipaddress.IPv6Address, set[str]] = {}
        for src, ids in alerts:
            ip = _canon_ip(src)
            if ip is not None and ip in net:
                candidates.setdefault(ip, set()).update(str(i) for i in (ids or [])[:200])
        wanted = {i for ids in candidates.values() for i in ids}
        if wanted:
            found = await session.execute(
                select(EventRow.id, EventRow.source_ip, EventRow.data).where(EventRow.id.in_(wanted))
            )
            for _eid, ev_ip, data in found.all():
                nested = (data.get("source") or {}).get("ip") if isinstance(data, dict) else None
                origin = _canon_ip(ev_ip) or _canon_ip(nested if isinstance(nested, str) else None)
                if origin is not None and origin in candidates and str(_eid) in candidates[origin]:
                    return None
    return incident_id, sorted(str(ip) for ip in sources)[:20]


def _is_range(target: str) -> bool:
    """True for a target covering more than one address (validated targets are a bare IP or a CIDR)."""
    return "/" in target


def _initial_result(
    notes: tuple[str, ...],
    hold: ResponseSuppressionRow | None,
    shared: str | None = None,
    extras: dict[str, Any] | None = None,
) -> dict[str, Any]:
    all_notes = list(notes)
    if shared is not None:
        all_notes.append(
            f"target is inside response.shared_cidrs ({shared}): the address may be shared by many legitimate "
            "users (carrier-grade NAT, corporate NAT, a proxy); never auto-approved"
        )
    result: dict[str, Any] = {"validation_notes": all_notes} if all_notes else {}
    if extras:
        result.update(extras)
    if shared is not None:
        result["shared_address"] = shared
    if hold is not None:
        # Shown in the UI: why this proposal waits for a human although auto-approve may be on.
        result["suppression"] = {
            "id": hold.id,
            "mode": hold.mode,
            "expires_at": hold.expires_at.isoformat() if hold.expires_at else None,
        }
    return result


# ---------------------------------------------------------------- approve / execute


async def approve_action(action_id: str, *, actor: str) -> ResponseAction:
    """Record the approval (atomically, only from ``proposed``), then execute."""
    now = utcnow()
    async with session_scope() as session:
        res = await session.execute(
            update(ResponseActionRow)
            .where(ResponseActionRow.id == action_id, ResponseActionRow.status == ActionStatus.PROPOSED.value)
            .values(
                status=ActionStatus.APPROVED.value,
                approved_by=actor[:64],
                approved_at=now,
                updated_at=now,
            )
            .execution_options(synchronize_session=False)
        )
        if res.rowcount != 1:  # type: ignore[attr-defined]
            row = await session.get(ResponseActionRow, action_id)
            if row is None:
                raise ActionNotFound(action_id)
            raise ActionStateError(f"action is {row.status}; only proposed actions can be approved")
        row = await session.get(ResponseActionRow, action_id, populate_existing=True)
        assert row is not None
        # Audit #130: freeze what was approved (later proposals become notes, but keep a copy regardless).
        snapshot = {
            "action_type": row.action_type,
            "target": row.target,
            "params": dict(row.params or {}),
            "ttl_minutes": row.ttl_minutes,
            "reason": row.reason,
            "incident_id": row.incident_id,
            "alert_id": row.alert_id,
            "proposed_by": row.proposed_by,
            "proposed_by_user": row.proposed_by_user,
            "approved_by": actor[:64],
            "approved_at": now.isoformat(),
            "self_approval": bool(row.proposed_by_user) and row.proposed_by_user == actor[:64],
        }
        row.result = {**(row.result or {}), "approval_snapshot": snapshot}
        await record_audit(
            actor,
            "response.approve",
            target=action_id,
            details={**snapshot, "reason": (row.reason or "")[:MAX_AUDIT_REASON_CHARS]},
            session=session,
        )
        approved = _schema(row)
    await bus.publish("action.updated", approved)
    return await _execute(action_id)


@dataclass(frozen=True)
class _Snapshot:
    """Plain copy of the stored fields an executor request is built from (no live ORM object)."""

    id: str
    action_type: str
    target: str
    params: dict[str, Any]
    ttl_minutes: int | None
    incident_id: str | None
    alert_id: str | None
    result: dict[str, Any]

    @classmethod
    def of(cls, row: ResponseActionRow) -> _Snapshot:
        return cls(
            id=row.id,
            action_type=row.action_type,
            target=row.target,
            params=dict(row.params or {}),
            ttl_minutes=row.ttl_minutes,
            incident_id=row.incident_id,
            alert_id=row.alert_id,
            result=dict(row.result or {}),
        )


def _request(snap: _Snapshot, v: ValidatedAction | None = None) -> ExecutionRequest:
    """Executor input. For apply() it comes from a fresh validation; revert() uses the stored (already
    validated) values - removing enforcement is always safe."""
    ttl = v.ttl_minutes if v is not None else snap.ttl_minutes
    return ExecutionRequest(
        action_id=snap.id,
        action_type=v.action_type if v is not None else ActionType(snap.action_type),
        target=v.target if v is not None else snap.target,
        params=dict(v.params) if v is not None else dict(snap.params),
        ttl_seconds=ttl * 60 if ttl else None,
        incident_id=snap.incident_id,
        alert_id=snap.alert_id,
        state=dict(snap.result),
    )


async def _execute(action_id: str) -> ResponseAction:
    """Run the executor for an APPROVED action. The single call site of ``Executor.apply``."""
    async with session_scope() as session:
        row = await session.get(ResponseActionRow, action_id)
        if row is None:
            raise ActionNotFound(action_id)
        if row.status != ActionStatus.APPROVED.value or not row.approved_by or row.approved_at is None:
            raise ActionStateError("refusing to execute an action that has not been approved")
        snapshot = _Snapshot.of(row)

    outcome: dict[str, Any] = {}
    error: str | None = None
    v: ValidatedAction | None = None
    try:
        # Re-validate under the *current* config (e.g. protected CIDRs added since the proposal).
        v = validate_action(
            snapshot.action_type,
            snapshot.target,
            snapshot.params,
            snapshot.ttl_minutes,
            incident_id=snapshot.incident_id,
            alert_id=snapshot.alert_id,
            protected_assets=await protected_asset_networks(),
        )
        outcome = await get_executor(v.action_type).apply(_request(snapshot, v))
    except (ActionValidationError, ExecutorError) as exc:
        error = str(exc)
    except Exception as exc:
        log.exception("executor for action %s crashed", action_id)
        error = f"executor error: {type(exc).__name__}"

    now = utcnow()
    async with session_scope() as session:
        row = await session.get(ResponseActionRow, action_id)
        assert row is not None
        result = dict(row.result or {})
        if error is not None or v is None:
            row.status = ActionStatus.FAILED.value
            result["error"] = error
            audit_action = "response.execute_failed"
        else:
            result.update(outcome)
            row.executed_at = now
            if v.action_type in ONE_SHOT_ACTIONS:
                row.status = ActionStatus.EXPIRED.value
                result["one_shot"] = True
            else:
                row.status = ActionStatus.ACTIVE.value
                row.expires_at = now + timedelta(minutes=v.ttl_minutes) if v.ttl_minutes else None
            audit_action = "response.execute"
        row.result = result
        row.updated_at = now
        await record_audit(
            row.approved_by or "unknown",
            audit_action,
            target=row.id,
            details={"action_type": row.action_type, "target": row.target, "error": error},
            session=session,
        )
        final = _schema(row)
    await bus.publish("action.updated", final)
    return final


# ---------------------------------------------------------------- reject / revert / expire


async def reject_action(
    action_id: str, *, actor: str, reason: str | None = None, suppress_options: SuppressOptions | None = None
) -> ResponseAction:
    """Reject a proposal. Always records a suppression (audit #63): ``suppress`` when requested, otherwise
    the ``manual_only`` cooldown, so the same proposal cannot come straight back auto-approved."""
    now = utcnow()
    async with session_scope() as session:
        res = await session.execute(
            update(ResponseActionRow)
            .where(ResponseActionRow.id == action_id, ResponseActionRow.status == ActionStatus.PROPOSED.value)
            .values(status=ActionStatus.REJECTED.value, updated_at=now)
            .execution_options(synchronize_session=False)
        )
        row = await session.get(ResponseActionRow, action_id, populate_existing=True)
        if row is None:
            raise ActionNotFound(action_id)
        if res.rowcount != 1:  # type: ignore[attr-defined]
            raise ActionStateError(f"action is {row.status}; only proposed actions can be rejected")
        result = dict(row.result or {})
        result["rejected_by"] = actor[:64]
        if reason:
            result["rejection_reason"] = reason.strip()[:2000]
        row.result = result
        await record_audit(
            actor, "response.reject", target=action_id, details={"reason": reason or ""}, session=session
        )
        held = await suppress.record_decision(
            session,
            row,
            actor=actor,
            decision="reject",
            options=suppress_options,
            reason=reason,
            now=now,
            settings=get_settings().response,
        )
        if held is not None:
            row.result = {**result, "suppression_id": held.id}
        rejected = _schema(row)
    await bus.publish("action.updated", rejected)
    return rejected


async def _set_result(action_id: str, **values: Any) -> ResponseAction:
    async with session_scope() as session:
        row = await session.get(ResponseActionRow, action_id)
        assert row is not None
        result = dict(row.result or {})
        result.update(values)
        row.result = result
        row.updated_at = utcnow()
        return _schema(row)


async def revert_action(
    action_id: str, *, actor: str, reason: str | None = None, suppress_options: SuppressOptions | None = None
) -> ResponseAction:
    """Undo an active action. Status flips to ``reverted`` first, so the Gate stops enforcing immediately.

    Records a suppression like :func:`reject_action`. It is kept even if the executor's revert fails (the
    action is then ``active`` again): it only stops re-proposals, it never enforces anything.
    """
    now = utcnow()
    async with session_scope() as session:
        row = await session.get(ResponseActionRow, action_id)
        if row is None:
            raise ActionNotFound(action_id)
        if not row.reversible:
            raise ActionStateError(f"{row.action_type} actions cannot be reverted")
        res = await session.execute(
            update(ResponseActionRow)
            .where(ResponseActionRow.id == action_id, ResponseActionRow.status == ActionStatus.ACTIVE.value)
            .values(status=ActionStatus.REVERTED.value, reverted_at=now, updated_at=now)
            .execution_options(synchronize_session=False)
        )
        if res.rowcount != 1:  # type: ignore[attr-defined]
            raise ActionStateError(f"action is {row.status}; only active actions can be reverted")
        await record_audit(
            actor, "response.revert", target=action_id, details={"reason": reason or ""}, session=session
        )
        row = await session.get(ResponseActionRow, action_id, populate_existing=True)
        assert row is not None
        held = await suppress.record_decision(
            session,
            row,
            actor=actor,
            decision="revert",
            options=suppress_options,
            reason=reason,
            now=now,
            settings=get_settings().response,
        )
        extra: dict[str, Any] = {}
        if reason:
            extra["revert_reason"] = reason.strip()[:2000]
        if held is not None:
            extra["suppression_id"] = held.id
        if extra:
            row.result = {**(row.result or {}), **extra}
        req = _request(_Snapshot.of(row))
    try:
        outcome = await get_executor(req.action_type).revert(req)
    except Exception as exc:
        message = str(exc) if isinstance(exc, ExecutorError) else f"revert error: {type(exc).__name__}"
        if not isinstance(exc, ExecutorError):
            log.exception("revert of action %s crashed", action_id)
        async with session_scope() as session:
            await session.execute(
                update(ResponseActionRow)
                .where(
                    ResponseActionRow.id == action_id,
                    ResponseActionRow.status == ActionStatus.REVERTED.value,
                )
                .values(status=ActionStatus.ACTIVE.value, reverted_at=None)
                .execution_options(synchronize_session=False)
            )
            await record_audit(
                actor, "response.revert_failed", target=action_id, details={"error": message}, session=session
            )
        restored = await _set_result(action_id, revert_error=message)
        await bus.publish("action.updated", restored)
        raise ActionExecutionError(message) from None
    reverted = await _set_result(action_id, revert=outcome)
    await bus.publish("action.updated", reverted)
    return reverted


async def expire_due_actions(now: datetime | None = None) -> int:
    """Expire active actions past ``expires_at``: flip to ``expired`` (atomically), then revert."""
    now = now or utcnow()
    async with session_scope() as session:
        due = list(
            (
                await session.execute(
                    select(ResponseActionRow.id).where(
                        ResponseActionRow.status == ActionStatus.ACTIVE.value,
                        ResponseActionRow.expires_at.is_not(None),
                        ResponseActionRow.expires_at <= now,
                    )
                )
            )
            .scalars()
            .all()
        )
    expired = 0
    for action_id in due:
        async with session_scope() as session:
            res = await session.execute(
                update(ResponseActionRow)
                .where(
                    ResponseActionRow.id == action_id,
                    ResponseActionRow.status == ActionStatus.ACTIVE.value,
                    ResponseActionRow.expires_at
                    <= now,  # not extended meanwhile (response.extend_on_evidence)
                )
                .values(status=ActionStatus.EXPIRED.value, updated_at=utcnow())
                .execution_options(synchronize_session=False)
            )
            if res.rowcount != 1:  # type: ignore[attr-defined]
                continue  # reverted concurrently
            await record_audit(EXPIRY_ACTOR, "response.expire", target=action_id, session=session)
            row = await session.get(ResponseActionRow, action_id, populate_existing=True)
            assert row is not None
            req = _request(_Snapshot.of(row))
        try:
            outcome = await get_executor(req.action_type).revert(req)
            final = await _set_result(action_id, revert=outcome)
        except Exception as exc:
            message = str(exc) if isinstance(exc, ExecutorError) else type(exc).__name__
            log.warning("revert on expiry failed for action %s: %s", action_id, message)
            final = await _set_result(action_id, revert_error=message)
        expired += 1
        await bus.publish("action.updated", final)
    return expired


async def revoke_disallowed_actions(now: datetime | None = None) -> int:
    """Revert active network actions that the *current* settings refuse (audit #64).

    E.g. a CIDR added to ``response.protected_cidrs`` after the block was approved: ``build_gate_policy`` already
    stops serving such rows; this records the transition (``reverted``, audit ``response.auto_revert`` by
    ``system:settings``, ``result.auto_reverted``) and runs the executor's revert, which matters for
    ``nftables_block`` (the element lives in the kernel set). Run by the expiry job and at startup.
    """
    now = now or utcnow()
    settings = get_settings().response
    async with session_scope() as session:
        rows = list(
            (
                await session.execute(
                    select(ResponseActionRow).where(
                        ResponseActionRow.status == ActionStatus.ACTIVE.value,
                        ResponseActionRow.action_type.in_([t.value for t in NETWORK_ACTIONS]),
                    )
                )
            )
            .scalars()
            .all()
        )
        refused = [
            (row.id, error)
            for row, error in refused_by_settings(rows, settings, await protected_asset_networks())[1]
        ]
    revoked = 0
    for action_id, error in refused:
        async with session_scope() as session:
            res = await session.execute(
                update(ResponseActionRow)
                .where(
                    ResponseActionRow.id == action_id, ResponseActionRow.status == ActionStatus.ACTIVE.value
                )
                .values(status=ActionStatus.REVERTED.value, reverted_at=now, updated_at=now)
                .execution_options(synchronize_session=False)
            )
            if res.rowcount != 1:  # type: ignore[attr-defined]
                continue  # reverted / expired concurrently
            await record_audit(
                SETTINGS_ACTOR,
                "response.auto_revert",
                target=action_id,
                details={"error": error},
                session=session,
            )
            row = await session.get(ResponseActionRow, action_id, populate_existing=True)
            assert row is not None
            row.result = {**(row.result or {}), "auto_reverted": {"reason": error, "at": now.isoformat()}}
            req = _request(_Snapshot.of(row))
        log.warning("reverted active action %s: refused by current settings (%s)", action_id, error)
        try:
            outcome = await get_executor(req.action_type).revert(req)
            final = await _set_result(action_id, revert=outcome)
        except Exception as exc:
            message = str(exc) if isinstance(exc, ExecutorError) else type(exc).__name__
            log.warning("revert of action %s (refused by settings) failed: %s", action_id, message)
            final = await _set_result(action_id, revert_error=message)
        revoked += 1
        await bus.publish("action.updated", final)
    return revoked


# ---------------------------------------------------------------- queries


async def get_action(action_id: str) -> ResponseAction:
    async with session_scope() as session:
        row = await session.get(ResponseActionRow, action_id)
        if row is None:
            raise ActionNotFound(action_id)
        return _schema(row)


async def list_actions(
    *,
    status: ActionStatus | None = None,
    incident_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> Page[ResponseAction]:
    conds = []
    if status is not None:
        conds.append(ResponseActionRow.status == status.value)
    if incident_id is not None:
        conds.append(ResponseActionRow.incident_id == incident_id)
    async with session_scope() as session:
        total = int(
            (
                await session.execute(select(func.count()).select_from(ResponseActionRow).where(*conds))
            ).scalar_one()
        )
        rows = (
            (
                await session.execute(
                    select(ResponseActionRow)
                    .where(*conds)
                    .order_by(ResponseActionRow.created_at.desc(), ResponseActionRow.id.desc())
                    .limit(limit)
                    .offset(offset)
                )
            )
            .scalars()
            .all()
        )
        return Page[ResponseAction](items=[_schema(r) for r in rows], total=total, limit=limit, offset=offset)


# ---------------------------------------------------------------- startup recovery


@on_startup
async def _fail_interrupted_actions() -> None:
    """An ``approved`` row with no ``executed_at`` at startup was interrupted mid-execution.

    It is marked ``failed`` (never re-executed automatically): a human re-proposes if still needed.
    """
    async with session_scope() as session:
        rows = (
            (
                await session.execute(
                    select(ResponseActionRow).where(
                        ResponseActionRow.status == ActionStatus.APPROVED.value,
                        ResponseActionRow.executed_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        for row in rows:
            row.status = ActionStatus.FAILED.value
            row.result = {**(row.result or {}), "error": "interrupted before execution completed"}
            row.updated_at = utcnow()
            await record_audit(
                "system",
                "response.execute_failed",
                target=row.id,
                details={"error": "interrupted"},
                session=session,
            )
    if rows:
        log.warning("marked %d interrupted response actions as failed", len(rows))


@on_startup
async def _revoke_on_startup() -> None:
    """Safety settings usually change with a restart: apply them to active actions right away (audit #64)."""
    try:
        await revoke_disallowed_actions()
    except Exception:
        log.exception("could not re-check active actions against the current settings")
