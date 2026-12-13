"""Corroboration of a ``block_ip`` proposal and ranges that never get proposals (ADR-0012 S2, #154, #210 (3)).

Why: the rule verdict proposed ``block_ip`` for any single critical alert, and an LLM recommendation became a proposal
the same way (``triage.service._propose_actions`` is their common entry). A benign user who pastes technical text
into one free-text field was offered to the approver for blocking (#154). Proposals are always approved by a person,
but a noisy approval queue trains people to approve.

A ``block_ip`` needs one of:

* a **deception trip** in the evidence: an alert of a ``deception.*`` rule or an alert tagged ``ai_canary`` (a decoy
  value is never held by a benign user). Trips the detector itself grades as weak - ``provenance`` ``passive`` /
  ``induced``: fetched through a link by a preview bot, a cross-site sub-resource - do not count: the detector
  documents them as "not a basis for a block proposal" (``detect.detectors.deception_trip``);
* an **actor verdict** of ``automated_scanner`` or ``ai_agent`` (rule attribution of the subject, or the verdict's own);
* attack alerts on **two or more distinct routes** (route key = :func:`tokiwa.detect.web_common.path_key` of the
  alert's path) from the target.

Counts of alerts or of rules are *not* corroboration: the benign user of #154 posted 27 times to one field and got 26
alerts from several rules, which satisfies any count. A benign user stays on one route (the field they type in), an
attacker's exploration crosses routes. A human attacker who works on a single route gets a ``rate_limit`` proposal that
an analyst can escalate (``block_ip`` is still available to them by hand).

Nothing here executes anything; it only decides which action type a proposal carries.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import or_, select

from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.detect.suppress import route_of
from tokiwa.schemas.alerts import AlertStatus
from tokiwa.schemas.common import ActorType, Severity
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

DECEPTION_RULE_PREFIX = "deception."
CANARY_MARK = "ai_canary"
# ``details.provenance`` values of trips a third party can cause (tokiwa.deception.provenance): not corroboration.
WEAK_PROVENANCE = frozenset({"passive", "induced"})
SCANNER_OR_AI = frozenset({ActorType.AUTOMATED_SCANNER.value, ActorType.AI_AGENT.value})
_MAX_ALERTS_READ = 2000
MIN_ROUTES = 2


def is_deception_alert(
    rule_id: str, tags: Iterable[str] = (), entities: Mapping[str, str] | None = None
) -> bool:
    """A decoy / honeytoken / AI-canary trip (same markers as ``correlate.scoring`` and ``triage.fallback``)."""
    if rule_id.startswith(DECEPTION_RULE_PREFIX):
        return True
    if any(CANARY_MARK in str(t) for t in tags):
        return True
    return any(str(v) == CANARY_MARK for v in (entities or {}).values())


@dataclass(frozen=True)
class Corroboration:
    deception: bool = False
    actor: str | None = None  # the verdict that corroborates ("automated_scanner" / "ai_agent")
    routes: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.deception or self.actor is not None or len(self.routes) >= MIN_ROUTES

    @property
    def basis(self) -> str:
        parts: list[str] = []
        if self.deception:
            parts.append("deception trip")
        if self.actor:
            parts.append(f"actor {self.actor}")
        if len(self.routes) >= MIN_ROUTES:
            parts.append(f"{len(self.routes)} routes")
        return ", ".join(parts) or "none"


def no_corroboration_note(lang: str, routes: int) -> str:
    """Appended to the reason of a downgraded proposal, so the approver sees why it is a rate limit."""
    if lang == "ja":
        return (
            f" [裏付けなし: デセプションのトリップ・自動スキャナ/AI エージェントの判定・2 経路以上の攻撃のいずれもない"
            f"（確認できた経路 {routes}）ため block_ip を rate_limit に下げた。遮断が必要なら分析者が手で作る]"
        )
    return (
        " [no corroboration: no deception trip, no scanner / AI-agent verdict and attack alerts on "
        f"{routes} route(s) (need 2); block_ip downgraded to rate_limit. An analyst can still create a block by hand]"
    )


def append_note(reason: str, note: str, limit: int) -> str:
    """``reason`` + ``note`` within ``limit`` characters; the note is kept whole, the reason is cut."""
    if len(note) >= limit:
        return note[:limit]
    return reason[: limit - len(note)] + note


def _routes_of(entities_list: Iterable[Mapping[str, str]]) -> set[str]:
    out: set[str] = set()
    for ents in entities_list:
        route = route_of(dict(ents))
        if route:
            out.add(route)
    return out


async def corroborate(
    *,
    ips: Sequence[str],
    incident_id: str | None,
    window_hours: float,
    subject_tags: Iterable[str] = (),
    subject_entities: Mapping[str, str] | None = None,
    actor_types: Iterable[str | None] = (),
) -> Corroboration:
    """Evidence that a block of ``ips`` (one address, or the members of one campaign) is not a one-off.

    Reads the alerts from those addresses within ``window_hours`` and the incident's own alerts, never alerts that
    were marked false_positive or are info severity (downgraded / allowlisted). The subject's own markers
    (``subject_*``) are included so the verdict does not depend on the database round trip.
    """
    # The subject's own markers: only the canary mark (set by the detector on direct trips alone). A bare
    # ``deception.*`` rule id of the subject may be a weak trip; the alerts read below carry its provenance.
    deception = is_deception_alert("", subject_tags, subject_entities)
    actor = next((str(a) for a in actor_types if a is not None and str(a) in SCANNER_OR_AI), None)
    if deception or actor:
        return Corroboration(deception=deception, actor=actor)  # already enough: no database read
    entity_maps: list[Mapping[str, str]] = [subject_entities] if subject_entities else []

    cutoff = utcnow() - timedelta(hours=window_hours)
    conds = [AlertRow.source_ip.in_(list(ips))] if ips else []
    time_cond = AlertRow.last_seen >= cutoff
    if incident_id:
        time_cond = or_(time_cond, AlertRow.incident_id == incident_id)
    if conds:
        try:
            async with session_scope() as session:
                rows = (
                    await session.execute(
                        select(
                            AlertRow.rule_id,
                            AlertRow.tags,
                            AlertRow.entities,
                            AlertRow.severity,
                            AlertRow.status,
                            AlertRow.details,
                        )
                        .where(*conds, time_cond)
                        .order_by(AlertRow.last_seen.desc())
                        .limit(_MAX_ALERTS_READ)
                    )
                ).all()
        except Exception:
            # Unreadable evidence is "not corroborated": the proposal becomes the milder rate limit.
            log.exception("corroboration: reading the alerts of %d address(es) failed", len(ips))
            rows = []
        for rule_id, tags, entities, severity, status, details in rows:
            # Marked false_positive, or downgraded to info (allowlisted by the operator): not evidence.
            if status == AlertStatus.FALSE_POSITIVE.value or Severity(severity) == Severity.INFO:
                continue
            ents = dict(entities or {})
            provenance = (details or {}).get("provenance") if isinstance(details, dict) else None
            if is_deception_alert(rule_id, tags or [], ents):
                if provenance in WEAK_PROVENANCE:
                    continue  # a trip a third party can cause: neither a trip nor an attack route
                deception = True
            entity_maps.append(ents)
    return Corroboration(deception=deception, actor=actor, routes=tuple(sorted(_routes_of(entity_maps))))


def parse_networks(cidrs: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    out: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in cidrs:
        try:
            out.append(ipaddress.ip_network(str(raw).strip(), strict=False))
        except ValueError:
            log.warning("triage.no_proposal_cidrs: ignoring invalid entry %r", str(raw)[:64])
    return out


def in_no_proposal_range(target: str, cidrs: Iterable[str]) -> bool:
    """Is ``target`` (an address, or a CIDR for a campaign prefix) inside / overlapping a no-proposal range?"""
    try:
        net = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        return False
    return any(n.version == net.version and n.overlaps(net) for n in parse_networks(cidrs))
