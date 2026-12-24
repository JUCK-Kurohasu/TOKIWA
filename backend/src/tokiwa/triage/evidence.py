"""Evidence selection, compaction and validation for triage (FR-07, requirements 7-5).

Why compaction: the LLM only needs the parts of an event that carry signal. For HTTP that is the request line,
a short body prefix, a few headers, status and timing. Everything else (``raw``, full header maps, labels) is
dropped before redaction + the untrusted-data envelope, which keeps prompts cheap and shrinks the injection
surface.

Why validation: the model may cite ids that were never shown (hallucination or injected text). Only ids of
events that were actually put into the prompt are accepted; the rest are recorded as rejected.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokiwa.config import get_settings
from tokiwa.correlate.scoring import AlertFacts, extract_cves, incident_ai_score, infer_actor_type
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.intel import VulnRow
from tokiwa.db.models.telemetry import ActorSessionRow
from tokiwa.pipeline.store import get_events
from tokiwa.schemas.alerts import AlertStatus
from tokiwa.schemas.common import ActorType, Severity
from tokiwa.schemas.events import Event, EventKind
from tokiwa.triage.attribution import is_llm_verdict

BODY_HEAD_CHARS = 512
# header_order is the arrival order of the sender's header names (attacker-chosen): at most this many, this long (#58).
MAX_HEADER_ORDER = 30
HEADER_NAME_CHARS = 64
# Request headers worth showing to the model (values are redacted by untrusted_block()).
HTTP_HEADER_ALLOW = (
    "user-agent",
    "referer",
    "origin",
    "content-type",
    "accept",
    "accept-language",
    "accept-encoding",
    "x-forwarded-for",
    "x-requested-with",
    "next-action",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-ch-ua",
)
_NON_HTTP_EXCLUDE = {
    "id",
    "timestamp",
    "ingested_at",
    "kind",
    "dataset",
    "source",
    "destination",
    "host",
    "session_id",
    "tags",
    "labels",
    "sensor_id",
    "asset_id",
    "raw",  # never sent to the LLM (forensics only)
    "http",
}
MAX_SUBJECT_ALERTS = 20
MAX_SESSIONS = 5
MAX_VULNS = 10


IDS_DETECTOR = "net.ids_alert"


def _ids_untargetable(rows: Sequence[AlertRow]) -> list[str]:
    """Sources of IDS alerts without ``attacker_ip``, minus sources that a non-IDS alert also reports."""
    ids_sources: list[str] = []
    other_sources: set[str] = set()
    for a in rows:
        ip = _norm_ip(a.source_ip)
        if not ip:
            continue
        if a.detector == IDS_DETECTOR:
            if not _norm_ip((a.entities or {}).get(ATTACKER_ENTITY)) and ip not in ids_sources:
                ids_sources.append(ip)
        else:
            other_sources.add(ip)
    return [ip for ip in ids_sources if ip not in other_sources]


class SubjectAlert(BaseModel):
    id: str
    rule_id: str
    title: str
    severity: Severity
    category: str
    ai_score: float | None = None
    confidence: float = 0.7
    count: int = 1
    mitre: list[str] = Field(default_factory=list)


class TriageSubject(BaseModel):
    """What is being triaged, as shown to the model (inside an untrusted envelope) and to the rule fallback.

    The mock LLM responder parses this block back out of the prompt, so the fallback and the mock produce the
    same verdict for the same input.
    """

    kind: Literal["alert", "incident"]
    id: str
    title: str
    description: str = ""
    severity: Severity
    category: str
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    ai_score: float | None = None
    actor_type: str | None = None  # rule-based attribution (incidents)
    mitre: list[str] = Field(default_factory=list)
    kill_chain: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    entities: dict[str, str] = Field(default_factory=dict)
    # Detector-assigned roles (entities ``attacker_ip`` / ``victim_ip``, e.g. from net.ids_alert) of every alert of the
    # subject. A response is aimed at an attacker address and never at a victim one (audit #217).
    attacker_ips: list[str] = Field(default_factory=list)
    victim_ips: list[str] = Field(default_factory=list)
    # Source addresses of IDS alerts (detector net.ids_alert) that name no attacker_ip: such a source can be one of our
    # own hosts (a Zeek Software:: / Weird:: notice), so it is never a response target and is not guessed from
    # ``source_ip``. Addresses a non-IDS alert of the same subject also reports are not listed.
    untargetable_ips: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    count: int = 1
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    alerts: list[SubjectAlert] = Field(default_factory=list)

    @property
    def no_target_ips(self) -> list[str]:
        """Addresses a response must never be aimed at (victims and unattributed IDS sources)."""
        return [*self.victim_ips, *self.untargetable_ips]


def _subject_alert(row: AlertRow) -> SubjectAlert:
    return SubjectAlert(
        id=row.id,
        rule_id=row.rule_id,
        title=row.title[:300],
        severity=Severity(row.severity),
        category=row.category,
        ai_score=row.ai_score,
        confidence=row.confidence,
        count=row.count,
        mitre=list(row.mitre or [])[:10],
    )


def alert_subject(row: AlertRow, *, ai_threshold: float | None = None) -> TriageSubject:
    """A lone alert as the subject of triage.

    Its AI score goes through the same cap as an incident's (:func:`tokiwa.correlate.scoring.incident_ai_score`): a signal
    that people produce too - a hidden development note's value, an explained payload - does not make an alert an AI agent
    just because the alert is triaged before (or without) its incident. The actor decides the proposal (deceive instead of
    rate limit) and counts as corroboration for a block, so the two paths have to agree.
    """
    threshold = get_settings().detection.ai_agent_threshold if ai_threshold is None else ai_threshold
    return TriageSubject(
        kind="alert",
        id=row.id,
        title=row.title[:500],
        description=(row.description or "")[:2000],
        severity=Severity(row.severity),
        category=row.category,
        confidence=row.confidence,
        ai_score=incident_ai_score([(row.rule_id, row.ai_score)], threshold),
        mitre=list(row.mitre or []),
        rule_ids=[row.rule_id],
        source_ips=[row.source_ip] if row.source_ip else [],
        tags=list(row.tags or []),
        entities=dict(row.entities or {}),
        attacker_ips=entity_ips([row.entities or {}], ATTACKER_ENTITY),
        victim_ips=entity_ips([row.entities or {}], VICTIM_ENTITY),
        untargetable_ips=_ids_untargetable([row]),
        cves=sorted(extract_cves(row.entities or {}, row.tags or [], row.details or {})),
        count=row.count,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
    )


def rule_actor_type(
    alerts: Sequence[AlertRow],
    *,
    ai_score: float | None,
    ai_threshold: float,
    session_classifications: Sequence[str],
) -> ActorType:
    """Attribution from rules only (same inputs as correlation), never from a stored LLM verdict (#62)."""
    active = [a for a in alerts if a.status != AlertStatus.FALSE_POSITIVE] or list(alerts)
    facts = [
        AlertFacts(
            rule_id=a.rule_id,
            category=a.category,
            severity=a.severity,
            ai_score=a.ai_score,
            tags=list(a.tags or []),
            entities=dict(a.entities or {}),
        )
        for a in active
    ]
    return infer_actor_type(
        facts, ai_score=ai_score, ai_threshold=ai_threshold, session_classifications=session_classifications
    )


def incident_subject(
    row: IncidentRow, alerts: Sequence[AlertRow], *, rule_actor: ActorType | str | None = None
) -> TriageSubject:
    """The incident as TOKIWA's detectors describe it - nothing a model wrote (#62).

    ``row.summary`` is used only while it is still the correlator's (or the rule verdict's) text; once an LLM verdict
    has overwritten it, it is left out here and shown separately as ``previous_llm_verdict``. ``actor_type`` is the
    rule attribution passed in (``rule_actor``), not ``row.actor_type``, which an LLM tie-break may have set.
    """
    ordered = sorted(alerts, key=lambda a: (-Severity(a.severity).rank, -a.last_seen.timestamp()))
    entities: dict[str, str] = {}
    cves: set[str] = set()
    tags: list[str] = list(row.tags or [])
    for a in reversed(ordered):  # most severe alert wins on key collisions
        entities.update(a.entities or {})
        cves |= extract_cves(a.entities or {}, a.tags or [], a.details or {})
        tags.extend(t for t in (a.tags or []) if t not in tags)
    confidences = [a.confidence for a in alerts] or [0.7]
    return TriageSubject(
        kind="incident",
        id=row.id,
        title=row.title[:500],
        description="" if is_llm_verdict(row.triage) else (row.summary or "")[:2000],
        severity=Severity(row.severity),
        category=row.category,
        confidence=max(confidences),
        ai_score=row.ai_score,
        actor_type=str(rule_actor) if rule_actor is not None else None,
        mitre=list(row.mitre or []),
        kill_chain=list(row.kill_chain or []),
        rule_ids=list(dict.fromkeys(a.rule_id for a in ordered)),
        source_ips=list(row.source_ips or []),
        tags=tags[:50],
        entities=entities,
        attacker_ips=entity_ips([a.entities or {} for a in ordered], ATTACKER_ENTITY),
        victim_ips=entity_ips([a.entities or {} for a in ordered], VICTIM_ENTITY),
        untargetable_ips=_ids_untargetable(ordered),
        cves=sorted(cves),
        count=row.alert_count,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        alerts=[_subject_alert(a) for a in ordered[:MAX_SUBJECT_ALERTS]],
    )


def _preference(ids: Sequence[str]) -> list[str]:
    """First evidence (the trigger) then newest -> oldest."""
    if not ids:
        return []
    return list(dict.fromkeys([ids[0], *reversed(ids[1:])]))


def select_alert_evidence(ids: Sequence[str], limit: int) -> list[str]:
    return _preference(ids)[: max(0, limit)]


def select_incident_evidence(alerts: Sequence[AlertRow], limit: int) -> list[str]:
    """Round-robin over alerts (most severe first) so every alert contributes before any gets a second slot."""
    ordered = sorted(alerts, key=lambda a: (-Severity(a.severity).rank, -a.last_seen.timestamp()))
    queues = [_preference(list(a.evidence_event_ids or [])) for a in ordered]
    out: list[str] = []
    seen: set[str] = set()
    depth = 0
    while len(out) < limit and any(depth < len(q) for q in queues):
        for q in queues:
            if depth < len(q) and q[depth] not in seen:
                seen.add(q[depth])
                out.append(q[depth])
                if len(out) >= limit:
                    break
        depth += 1
    return out


def _endpoint(ep: Any) -> dict[str, Any]:
    return {
        k: v
        for k, v in ep.model_dump(mode="json", exclude_none=True).items()
        if k in ("ip", "port", "geo_country", "asn_org")
    }


def compact_event(event: Event) -> dict[str, Any]:
    """Signal-bearing subset of an event for the prompt (still untrusted: wrap with untrusted_block)."""
    d: dict[str, Any] = {
        "id": event.id,
        "ts": event.timestamp.isoformat(),
        "kind": str(event.kind),
        "dataset": event.dataset,
    }
    if event.source is not None:
        d["src"] = _endpoint(event.source)
    if event.destination is not None:
        d["dst"] = _endpoint(event.destination)
    if event.host is not None and event.host.name:
        d["host"] = event.host.name
    if event.session_id:
        d["session_id"] = event.session_id
    if event.tags:
        d["tags"] = event.tags[:10]
    if event.http is not None:
        h = event.http
        # Key order is part of the contract (#58): what identifies the request (method / path / query / body) comes
        # first, the headers and their arrival order last. The evidence list is rendered without sorting keys and
        # shrunk from the end, so attacker-chosen header names can never push the payload out of a size budget.
        http: dict[str, Any] = {
            "method": h.method,
            "host": h.host,
            "path": h.path,
            "query": h.query,
            "body_head": h.request_body[:BODY_HEAD_CHARS] if h.request_body else None,
            "status": h.status,
            "duration_ms": h.duration_ms,
            "response_size": h.response_size,
            "request_body_size": h.request_body_size,
            "content_type": h.content_type,
        }
        headers = {k.lower(): v for k, v in h.headers.items() if k.lower() in HTTP_HEADER_ALLOW}
        if h.user_agent and "user-agent" not in headers:
            headers["user-agent"] = h.user_agent
        if headers:
            http["headers"] = headers
        if h.header_order:
            # Names are chosen by the sender: bounded in count and length (same limits as copilot's event_brief).
            http["header_order"] = [str(n)[:HEADER_NAME_CHARS] for n in h.header_order[:MAX_HEADER_ORDER]]
        d["http"] = {k: v for k, v in http.items() if v not in (None, "", [], {})}
    if event.kind != EventKind.HTTP or event.http is None:
        d.update(event.model_dump(mode="json", exclude_none=True, exclude=_NON_HTTP_EXCLUDE))
    return d


def validate_evidence_ids(cited: Iterable[str], allowed: Iterable[str]) -> tuple[list[str], list[str]]:
    """Split cited ids into (valid, rejected). Order is preserved and duplicates removed."""
    allowed_set = set(allowed)
    valid: list[str] = []
    rejected: list[str] = []
    for raw in cited:
        eid = str(raw).strip()
        if not eid:
            continue
        bucket = valid if eid in allowed_set else rejected
        if eid not in bucket:
            bucket.append(eid)
    return valid, rejected


def _norm_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


ATTACKER_ENTITY = "attacker_ip"
VICTIM_ENTITY = "victim_ip"


def entity_ips(entity_maps: Iterable[Mapping[str, str]], key: str) -> list[str]:
    """Canonical, de-duplicated addresses of entity ``key`` over several alerts (invalid values are skipped)."""
    out: list[str] = []
    for entities in entity_maps:
        ip = _norm_ip(entities.get(key)) if isinstance(entities.get(key), str) else None
        if ip and ip not in out:
            out.append(ip)
    return out


def role_filtered_targets(
    candidates: Iterable[str],
    evidence_ips: Iterable[str],
    attacker_ips: Sequence[str] = (),
    victim_ips: Sequence[str] = (),
) -> list[str]:
    """Candidate action targets after applying detector-assigned roles (audit #217).

    - A ``victim_ip`` is never a target.
    - With ``attacker_ip`` known, only those addresses are targets, even when they are the event's *destination*
      (the attacker is the destination of a reverse-direction IDS signature); the event source is then not guessed.
    - Without roles, the old rule: a single IP that is a source IP of the evidence.
    """
    victims = {n for n in (_norm_ip(x) for x in victim_ips) if n}
    attackers = [n for n in dict.fromkeys(_norm_ip(x) for x in attacker_ips) if n and n not in victims]
    allowed = [*evidence_ips, *attackers]
    pool = attackers if attackers else list(candidates)
    out: list[str] = []
    for c in pool:
        ip = normalize_action_target(c, allowed)
        if ip and ip not in victims and ip not in out:
            out.append(ip)
    return out


def normalize_action_target(target: str, evidence_ips: Iterable[str]) -> str | None:
    """Return the canonical IP if ``target`` is a single IP that appears as a *source* IP in the evidence.

    Deliberately strict (AGENTS.md §2-2): CIDRs, hostnames, URLs and destination (our own) addresses are
    refused, so model text can never widen the blast radius of a proposal.
    """
    ip = _norm_ip(target)
    if ip is None:
        return None
    allowed = {n for n in (_norm_ip(x) for x in evidence_ips) if n}
    return ip if ip in allowed else None


@dataclass
class TriageContext:
    """Everything the prompt (and the action validator) is built from."""

    evidence_ids: list[str] = field(default_factory=list)  # ids of events actually loaded and shown
    events: list[Event] = field(default_factory=list)
    sessions: list[dict[str, Any]] = field(default_factory=list)
    vulns: list[dict[str, Any]] = field(default_factory=list)
    # An earlier LLM verdict for the same incident (unverified model output, its own untrusted block; #62).
    previous_verdict: dict[str, Any] | None = None

    @property
    def source_ips(self) -> list[str]:
        return list(dict.fromkeys(e.source.ip for e in self.events if e.source is not None and e.source.ip))


async def load_context(
    session: AsyncSession, subject: TriageSubject, candidate_ids: Sequence[str]
) -> TriageContext:
    events = await get_events(session, list(candidate_ids))
    events.sort(key=lambda e: e.timestamp)
    ctx = TriageContext(evidence_ids=[e.id for e in events], events=events)

    session_ids = list(dict.fromkeys(e.session_id for e in events if e.session_id))
    if subject.entities.get("session_id"):
        session_ids.insert(0, subject.entities["session_id"])
    if session_ids:
        rows = (
            (await session.execute(select(ActorSessionRow).where(ActorSessionRow.id.in_(session_ids[:50]))))
            .scalars()
            .all()
        )
        rows = sorted(rows, key=lambda r: -(r.ai_score or 0.0))[:MAX_SESSIONS]
        ctx.sessions = [
            {
                "id": r.id,
                "source_ip": r.source_ip,
                "user_agent": r.user_agent,
                "first_seen": r.first_seen.isoformat(),
                "last_seen": r.last_seen.isoformat(),
                "request_count": r.request_count,
                "error_count": r.error_count,
                "unique_paths": r.unique_paths,
                "ai_score": r.ai_score,
                "classification": r.classification,
                "features": r.features,
            }
            for r in rows
        ]
    if subject.cves:
        vulns = (
            (await session.execute(select(VulnRow).where(VulnRow.id.in_(subject.cves[:50])))).scalars().all()
        )
        vulns = sorted(vulns, key=lambda v: (not v.kev, -(v.epss or 0.0)))[:MAX_VULNS]
        ctx.vulns = [
            {
                "id": v.id,
                "title": (v.title or "")[:300],
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "epss": v.epss,
                "kev": v.kev,
                "kev_ransomware": v.kev_ransomware,
                "cwe": v.cwe,
                "published": v.published.isoformat() if v.published else None,
            }
            for v in vulns
        ]
    return ctx
