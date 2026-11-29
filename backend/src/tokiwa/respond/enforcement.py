"""Is what the UI shows as "in force" really enforced? (audit #119 (c), #145 (4))

Gate actions become ``active`` when approved, but only a Gate that fetches the policy enforces them. Two checks run
every minute and raise alerts about the *enforcement*, never about an address (no source IP: nothing may be
proposed because of them):

* ``sensor.gate_silent`` — a Gate (one row of ``gate_polls``: token + address) that polled before has not polled
  for ``response.gate_silence_minutes``. High while Gate actions are active (they are not being enforced), else
  medium. A Gate that never polled is not tracked (there is nothing to compare with).
* ``response.block_not_enforced`` — a ``gate.*`` event answered 2xx/3xx from a source inside an active block,
  later than ``executed_at + response.enforcement_grace_seconds`` (the Gate picks a block up on its next poll; the
  first request after approval may still pass, #112). Events from other sensors (nginx, Zeek ...) do not count:
  traffic that bypasses the Gate is not blocked by design.

Alerts dedupe like any other (fingerprint per Gate / per action), so a lasting problem is one alert whose count
grows.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import timedelta

from sqlalchemy import select

from tokiwa.config import get_settings
from tokiwa.db.models.gate_status import GatePollRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.models.telemetry import EventRow
from tokiwa.db.session import session_scope
from tokiwa.runtime import periodic
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.response import ActionStatus
from tokiwa.schemas.triage import ActionType
from tokiwa.util import short_hash, utcnow

log = logging.getLogger(__name__)

GATE_ACTION_TYPES = (ActionType.BLOCK_IP, ActionType.RATE_LIMIT, ActionType.TARPIT, ActionType.DECEIVE)
CHECK_WINDOW = timedelta(minutes=5)
SILENCE_HORIZON = timedelta(hours=24)
# tokiwa.api.routes.ingest.LABEL_TRUST / TRUST_LOW (same values as tokiwa.detect.detectors.web_masked_payload).
TRUST_LABEL = "ingest.trust"
TRUST_LOW = "low"
MAX_EVENTS_PER_CHECK = 5000


async def _persist(drafts: list[AlertDraft]) -> None:
    if not drafts:
        return
    from tokiwa.detect.engine import get_detection_engine

    engine = get_detection_engine()
    async with session_scope() as session:
        created, updated, escalated = await engine.persist(session, drafts)
    await engine.publish(created, updated, escalated)


async def check_gate_silence() -> list[AlertDraft]:
    cfg = get_settings().response
    if cfg.gate_silence_minutes <= 0:
        return []
    now = utcnow()
    cutoff = now - timedelta(minutes=cfg.gate_silence_minutes)
    async with session_scope() as session:
        rows = list(
            (
                await session.execute(
                    select(GatePollRow).where(GatePollRow.last_seen >= now - SILENCE_HORIZON)
                )
            ).scalars()
        )
        # A row is one (token, address). A recreated container (new address) or a rotated token (#163) starts a
        # new row and leaves the old one behind: the Gate is not silent while another row of the same token or
        # token name keeps polling. Rows silent beyond SILENCE_HORIZON are decommissioned Gates, not alerts.
        alive_tokens = {r.token_id for r in rows if r.last_seen >= cutoff}
        alive_names = {r.token_name for r in rows if r.last_seen >= cutoff}
        silent = [
            r
            for r in rows
            if r.last_seen < cutoff and r.token_id not in alive_tokens and r.token_name not in alive_names
        ]
        if not silent:
            return []
        active = (
            await session.execute(
                select(ResponseActionRow.id).where(
                    ResponseActionRow.status == ActionStatus.ACTIVE.value,
                    ResponseActionRow.action_type.in_([a.value for a in GATE_ACTION_TYPES]),
                )
            )
        ).first() is not None
    drafts = []
    for g in silent:
        minutes = int((now - g.last_seen).total_seconds() // 60)
        drafts.append(
            AlertDraft(
                rule_id="sensor.gate_silent",
                title=f"Gate '{g.token_name}' ({g.source_ip}) has not fetched the policy for {minutes} min",
                description=(
                    "A TOKIWA Gate that used to poll the policy stopped. Blocks, rate limits, decoys and canaries "
                    "approved since then are not enforced by it"
                    + (" — Gate actions are active right now." if active else ".")
                    + " Check the Gate process, its token and its route to this server."
                ),
                severity=Severity.HIGH if active else Severity.MEDIUM,
                confidence=0.9,
                category=AlertCategory.ANOMALY,
                entities={"gate": g.token_name[:128], "gate_address": g.source_ip[:64]},
                tags=["sensor", "gate", "enforcement"],
                fingerprint=f"sensor.gate_silent|{g.id}",
                details={
                    "last_poll": g.last_seen.isoformat(),
                    "policy_version": g.last_version,
                    "active": active,
                },
            )
        )
    return drafts


async def check_block_enforcement() -> list[AlertDraft]:
    cfg = get_settings().response
    if cfg.enforcement_grace_seconds <= 0:
        return []
    now = utcnow()
    grace = timedelta(seconds=cfg.enforcement_grace_seconds)
    async with session_scope() as session:
        blocks = list(
            (
                await session.execute(
                    select(ResponseActionRow).where(
                        ResponseActionRow.status == ActionStatus.ACTIVE.value,
                        ResponseActionRow.action_type == ActionType.BLOCK_IP.value,
                        ResponseActionRow.executed_at.is_not(None),
                    )
                )
            ).scalars()
        )
        blocks = [b for b in blocks if b.executed_at is not None and b.executed_at + grace < now]
        if not blocks:
            return []
        since = max(now - CHECK_WINDOW, min(b.executed_at + grace for b in blocks if b.executed_at))
        rows = (
            await session.execute(
                select(EventRow.id, EventRow.source_ip, EventRow.timestamp, EventRow.sensor_id)
                .where(
                    EventRow.dataset.like("gate.%"),
                    EventRow.http_status >= 200,
                    EventRow.http_status < 400,
                    EventRow.timestamp > since,
                    EventRow.source_ip.is_not(None),
                )
                .order_by(EventRow.timestamp.desc())
                .limit(MAX_EVENTS_PER_CHECK)
            )
        ).all()
    nets = []
    for b in blocks:
        try:
            nets.append((b, ipaddress.ip_network(b.target, strict=False)))
        except ValueError:
            continue
    hits: dict[str, list[tuple[str, str, str | None]]] = {}
    for eid, src, ts, sensor in rows:
        if not src:
            continue
        try:
            addr = ipaddress.ip_address(src)
        except ValueError:
            continue
        for b, net in nets:
            if b.executed_at and ts > b.executed_at + grace and addr.version == net.version and addr in net:
                hits.setdefault(b.id, []).append((eid, src, sensor))
    if hits:
        # Events of a Gate dataset sent with a token without the gate scope are marked low-trust at ingest: an
        # ingest-only token could otherwise forge "passed" requests from a blocked address (the #40 class).
        ids = sorted({eid for found in hits.values() for eid, _, _ in found})
        async with session_scope() as session:
            labels = {
                eid: (data or {}).get("labels") or {}
                for eid, data in (
                    await session.execute(select(EventRow.id, EventRow.data).where(EventRow.id.in_(ids)))
                ).all()
            }
        low = {eid for eid, lab in labels.items() if lab.get(TRUST_LABEL) == TRUST_LOW}
        hits = {aid: [h for h in found if h[0] not in low] for aid, found in hits.items()}
    drafts = []
    for b, _ in nets:
        found = hits.get(b.id)
        if not found:
            continue
        sensors = sorted({s or "-" for _, _, s in found})[:5]
        drafts.append(
            AlertDraft(
                rule_id="response.block_not_enforced",
                title=f"Block of {b.target} is not enforced: {len(found)} request(s) answered through the Gate",
                description=(
                    f"The block of {b.target} (approved, active since {b.executed_at:%Y-%m-%d %H:%M} UTC) is shown as "
                    f"in force, but the Gate(s) {', '.join(sensors)} still answered {len(found)} request(s) from it "
                    "with 2xx/3xx. The Gate may not have this policy (not polling, another server, a token without "
                    "the gate scope) or the traffic reached it some other way."
                ),
                severity=Severity.HIGH,
                confidence=0.85,
                category=AlertCategory.POLICY,
                entities={"action_id": b.id, "target": b.target},
                evidence_event_ids=[eid for eid, _, _ in found[:20]],
                tags=["response", "enforcement"],
                fingerprint=f"response.block_not_enforced|{short_hash(b.id, 32)}",
                details={"action_id": b.id, "requests": len(found), "gates": sensors},
            )
        )
    return drafts


@periodic("response.enforcement_watch", 60.0, initial_delay=60.0)
async def enforcement_watch() -> None:
    try:
        drafts = [*(await check_gate_silence()), *(await check_block_enforcement())]
    except Exception:
        log.exception("enforcement watch failed")
        return
    await _persist(drafts)
