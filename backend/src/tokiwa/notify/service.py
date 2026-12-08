"""Notification service: bus subscriptions, channel fan-out, threshold + dedup, channel CRUD.

Subscriptions (registered at startup):
- ``alert.created``     -> every channel whose ``min_severity`` <= alert severity (a self-monitoring ``system.*`` alert:
  every channel, unless ``notify.system_alerts_ignore_min_severity`` is off)
- ``alert.escalated``   -> same, when a merged alert's severity went up (audit #74)
- ``incident.created``  -> same threshold rule
- ``incident.updated``  -> only when the severity went up (previous severity is remembered in memory)
- ``action.proposed``   -> approval request (severity "high"), unless ``notify.notify_action_proposals`` is off
- ``llm.config.changed`` -> "LLM settings were changed (who, which fields; never a value)" (severity "high", audit #228)

Dedup: the same target (alert source IP, incident id, action type+target) is notified at most once per
``notify.dedup_minutes`` unless the severity is higher than what was last sent. State is in-memory (resets on
restart, which at worst produces one extra notification).

Reliability (issue #199): an approval request that a channel does not accept (429 / timeout / 5xx ...) is kept in the
notification outbox (:mod:`tokiwa.notify.outbox`) and retried; while a retry is scheduled the dedup reservation is kept
(the outbox owns the delivery, a duplicate proposal must not send a second copy meanwhile).

Grouping (issue #188): the first approval request of a campaign (incident when there is none) is sent at once; the
following ones inside ``notify.proposal_group_seconds`` are collected and sent as one message by ``notify.proposal_groups``.
The proposals themselves are untouched - only the message count is reduced.

``notify.default_webhook_url`` acts as an implicit, read-only webhook channel (id ``default``).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select

from tokiwa.audit import record_audit
from tokiwa.bus import bus
from tokiwa.config import NotifySettings, get_settings
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.response import NotificationChannelRow, ResponseActionRow
from tokiwa.db.session import session_scope
from tokiwa.notify import outbox
from tokiwa.notify.channels import (
    ChannelConfigError,
    deliver,
    destination_label,
    mask_config,
    merge_masked,
    validate_config,
)
from tokiwa.notify.outbound import DeliveryError
from tokiwa.notify.render import (
    Notification,
    render_action,
    render_action_group,
    render_action_notice,
    render_alert,
    render_digest,
    render_incident,
    render_llm_config_change,
    render_test,
)
from tokiwa.runtime import on_shutdown, on_startup, periodic
from tokiwa.schemas.alerts import Alert, Incident
from tokiwa.schemas.common import Severity
from tokiwa.schemas.notify_outbox import OutboxStatus
from tokiwa.schemas.response import (
    ActionStatus,
    ChannelKind,
    NotificationChannel,
    NotificationChannelIn,
    ResponseAction,
)
from tokiwa.util import new_id, utcnow

log = logging.getLogger(__name__)

DEFAULT_CHANNEL_ID = "default"
_MAX_TRACKED = 10_000


class ChannelNotFound(LookupError):
    pass


@dataclass(frozen=True)
class ChannelTarget:
    id: str
    kind: ChannelKind
    name: str
    config: dict[str, Any]
    min_severity: Severity


class DeliveryResult(BaseModel):
    channel_id: str
    ok: bool
    error: str | None = None
    # Issue #199: the failure is kept in the outbox and will be retried. (The two below only steer that decision.)
    queued: bool = False
    retryable: bool = Field(default=True, exclude=True)
    retry_after: float | None = Field(default=None, exclude=True)


# ---------------------------------------------------------------- in-memory state


class _Deduper:
    def __init__(self) -> None:
        self._last: OrderedDict[str, tuple[datetime, int]] = OrderedDict()

    def should_send(self, key: str, severity: Severity, now: datetime, window: timedelta) -> bool:
        prev = self._last.get(key)
        if prev is None:
            return True
        sent_at, rank = prev
        return now - sent_at >= window or severity.rank > rank

    def mark(self, key: str, severity: Severity, now: datetime) -> None:
        self._last[key] = (now, severity.rank)
        self._last.move_to_end(key)
        while len(self._last) > _MAX_TRACKED:
            self._last.popitem(last=False)

    def peek(self, key: str) -> tuple[datetime, int] | None:
        return self._last.get(key)

    def restore(self, key: str, previous: tuple[datetime, int] | None) -> None:
        """Undo a reservation whose delivery failed everywhere."""
        if previous is None:
            self._last.pop(key, None)
        else:
            self._last[key] = previous

    def clear(self) -> None:
        self._last.clear()


_dedup = _Deduper()
_incident_severity: OrderedDict[str, int] = OrderedDict()
# Audit #117: check-and-reserve under one lock (bus handlers run concurrently: a burst used to pass the check
# before any of them marked the key), per-channel send budget, the held-back notifications, and a send cap.
_dedup_lock = asyncio.Lock()
_loop: asyncio.AbstractEventLoop | None = None  # the primitives below belong to this loop
_budget: dict[str, tuple[float, float]] = {}  # channel id -> (tokens, last refill monotonic)
_held: dict[str, list[str]] = {}  # channel id -> titles held back by the budget (count = len)
_send_slots: asyncio.Semaphore | None = None
_send_slots_size = 0
# Approval requests and tests always go out; only alert / incident traffic is budgeted.
_UNBUDGETED_KINDS = frozenset({"action", "test", "digest", "config"})
_MAX_HELD_TITLES = 200


# Issue #188: approval requests of one campaign / incident inside the grouping window.
_GROUP_MAX_PENDING = 500


@dataclass
class _ProposalGroup:
    scope: str  # "campaign" | "incident"
    scope_id: str
    window_end: float  # time.monotonic()
    pending: list[str] = field(default_factory=list)  # action ids not notified yet


_groups: dict[str, _ProposalGroup] = {}
_group_lock = asyncio.Lock()


def reset_notify_state() -> None:
    """For tests."""
    global _loop
    _dedup.clear()
    _incident_severity.clear()
    _budget.clear()
    _held.clear()
    _groups.clear()
    _loop = None


def _ensure_loop() -> None:
    """asyncio locks bind to the loop that first contends for them: a new loop (a test, an eval run) gets new ones."""
    global _loop, _dedup_lock, _send_slots, _group_lock
    loop = asyncio.get_running_loop()
    if loop is not _loop:
        _loop = loop
        _dedup_lock = asyncio.Lock()
        _group_lock = asyncio.Lock()
        _send_slots = None


def ensure_loop() -> None:
    _ensure_loop()


def send_slots(size: int) -> asyncio.Semaphore:
    """The shared in-flight send limit (``notify.max_concurrent_sends``), also used by the outbox retry job."""
    return _slots(size)


def _slots(size: int) -> asyncio.Semaphore:
    global _send_slots, _send_slots_size
    if _send_slots is None or _send_slots_size != size:
        _send_slots, _send_slots_size = asyncio.Semaphore(size), size
    return _send_slots


def _take_budget(channel_id: str, per_minute: int) -> bool:
    """Token bucket per channel: ``per_minute`` capacity, refilled at per_minute/60 a second."""
    if per_minute <= 0:
        return True
    now = time.monotonic()
    tokens, last = _budget.get(channel_id, (float(per_minute), now))
    tokens = min(float(per_minute), tokens + (now - last) * per_minute / 60.0)
    if tokens < 1.0:
        _budget[channel_id] = (tokens, now)
        return False
    _budget[channel_id] = (tokens - 1.0, now)
    return True


def _hold(channel_id: str, n: Notification) -> None:
    titles = _held.setdefault(channel_id, [])
    if len(titles) < _MAX_HELD_TITLES:
        titles.append(n.title)
    else:
        titles.append("")  # still counted, no more text kept


def _remember_incident(incident_id: str, severity: Severity) -> int | None:
    prev = _incident_severity.get(incident_id)
    _incident_severity[incident_id] = max(prev or 0, severity.rank)
    _incident_severity.move_to_end(incident_id)
    while len(_incident_severity) > _MAX_TRACKED:
        _incident_severity.popitem(last=False)
    return prev


# ---------------------------------------------------------------- channels


def _implicit_default(settings: NotifySettings) -> ChannelTarget | None:
    if not settings.default_webhook_url:
        return None
    return ChannelTarget(
        id=DEFAULT_CHANNEL_ID,
        kind=ChannelKind.WEBHOOK,
        name="default (notify.default_webhook_url)",
        config={"url": settings.default_webhook_url},
        min_severity=Severity(settings.default_min_severity),
    )


async def load_channels(settings: NotifySettings | None = None) -> list[ChannelTarget]:
    """Enabled DB channels plus the implicit default webhook."""
    s = settings or get_settings().notify
    async with session_scope() as session:
        rows = (
            (await session.execute(select(NotificationChannelRow).where(NotificationChannelRow.enabled)))
            .scalars()
            .all()
        )
        targets = [
            ChannelTarget(
                id=r.id,
                kind=ChannelKind(r.kind),
                name=r.name,
                config=dict(r.config or {}),
                min_severity=Severity(r.min_severity),
            )
            for r in rows
        ]
    default = _implicit_default(s)
    if default is not None:
        targets.append(default)
    return targets


async def _send(target: ChannelTarget, n: Notification, settings: NotifySettings) -> DeliveryResult:
    try:
        await deliver(target.kind, target.config, n, settings)
        return DeliveryResult(channel_id=target.id, ok=True)
    except DeliveryError as exc:
        log.warning("notification via channel %s (%s) failed: %s", target.id, target.kind, exc)
        return DeliveryResult(
            channel_id=target.id,
            ok=False,
            error=str(exc),
            retryable=exc.retryable,
            retry_after=exc.retry_after,
        )
    except Exception as exc:
        log.exception("notification via channel %s crashed", target.id)
        # An unexpected crash is most likely a bug, not an outage: retrying would repeat it for a day.
        return DeliveryResult(channel_id=target.id, ok=False, error=type(exc).__name__, retryable=False)


async def send_one(target: ChannelTarget, n: Notification, settings: NotifySettings) -> DeliveryResult:
    """One attempt through one channel (used by the outbox retry job)."""
    return await _send(target, n, settings)


async def resolve_target(
    channel_id: str, settings: NotifySettings | None = None
) -> tuple[ChannelTarget | None, bool]:
    """The channel as configured *now*: ``(target, False)``; ``(None, True)`` when it no longer exists;
    ``(None, False)`` when it exists but is disabled. Secrets are read here, at send time, never stored elsewhere."""
    s = settings or get_settings().notify
    if channel_id == DEFAULT_CHANNEL_ID:
        default = _implicit_default(s)
        return (default, False) if default is not None else (None, True)
    async with session_scope() as session:
        row = await session.get(NotificationChannelRow, channel_id)
        if row is None:
            return None, True
        if not row.enabled:
            return None, False
        return (
            ChannelTarget(
                id=row.id,
                kind=ChannelKind(row.kind),
                name=row.name,
                config=dict(row.config or {}),
                min_severity=Severity(row.min_severity),
            ),
            False,
        )


async def dispatch(
    n: Notification,
    *,
    respect_threshold: bool = True,
    respect_dedup: bool = True,
    channel_id: str | None = None,
    settings: NotifySettings | None = None,
) -> list[DeliveryResult]:
    """Fan a notification out to eligible channels."""
    s = settings or get_settings().notify
    _ensure_loop()
    now = utcnow()
    window = timedelta(minutes=max(0, s.dedup_minutes))
    reserved = False
    previous: tuple[datetime, int] | None = None
    if respect_dedup and n.dedup_key:
        async with _dedup_lock:  # check and reserve atomically (#117)
            if not _dedup.should_send(n.dedup_key, n.severity, now, window):
                log.debug("notification %s suppressed by dedup", n.dedup_key)
                return []
            previous = _dedup.peek(n.dedup_key)
            _dedup.mark(n.dedup_key, n.severity, now)
            reserved = True
    targets = [
        t
        for t in await load_channels(s)
        if (channel_id is None or t.id == channel_id)
        and (
            not respect_threshold
            or n.severity.at_least(t.min_severity)
            or (
                n.system and s.system_alerts_ignore_min_severity
            )  # #79: self-monitoring must not be filtered out
        )
    ]
    budgeted = respect_threshold and n.kind not in _UNBUDGETED_KINDS
    sendable: list[ChannelTarget] = []
    for t in targets:
        if budgeted and not _take_budget(t.id, s.max_per_minute):
            _hold(t.id, n)  # summed up by the digest job instead of flooding the channel
            continue
        sendable.append(t)
    slots = _slots(s.max_concurrent_sends)

    async def send(t: ChannelTarget) -> DeliveryResult:
        async with slots:
            return await _send(t, n, s)

    results = list(await asyncio.gather(*(send(t) for t in sendable))) if sendable else []
    if n.reliable:
        # #199: what no channel accepted is kept for retry (not for alert / incident traffic).
        for t, r in zip(sendable, results, strict=True):
            if not r.ok and await outbox.enqueue(t, n, r, s) is OutboxStatus.PENDING:
                r.queued = True
    # Only a successful delivery keeps the quiet window (an outage must not swallow the next one); a held-back
    # notification is delivered by the digest, so it keeps it too. A queued retry counts as delivery in progress
    # (#199): releasing the reservation would let the next duplicate send a second copy while the outbox still
    # holds the first. A failure that is not retried (refused destination, 404 ...) releases it as before.
    if reserved and not any(r.ok or r.queued for r in results) and len(sendable) == len(targets):
        async with _dedup_lock:
            _dedup.restore(n.dedup_key or "", previous)
    return results


@periodic("notify.digest", 60.0, initial_delay=60.0)
async def flush_digests() -> None:
    """Send each channel one summary of what its budget held back (audit #117). Never raises."""
    if not _held:
        return
    pending = {cid: titles for cid, titles in _held.items() if titles}
    _held.clear()
    s = get_settings().notify
    targets = {t.id: t for t in await load_channels(s)}
    for cid, titles in pending.items():
        target = targets.get(cid)
        if target is None:
            continue
        await _send(target, render_digest(len(titles), [t for t in titles if t], s), s)


# ---------------------------------------------------------------- bus handlers


def _coerce[M: BaseModel](model: type[M], payload: Any) -> M:
    return payload if isinstance(payload, model) else model.model_validate(payload)


async def on_alert_created(payload: Any) -> None:
    alert = _coerce(Alert, payload)
    await dispatch(render_alert(alert))


async def on_incident_created(payload: Any) -> None:
    incident = _coerce(Incident, payload)
    _remember_incident(incident.id, incident.severity)
    await dispatch(render_incident(incident))


async def on_incident_updated(payload: Any) -> None:
    incident = _coerce(Incident, payload)
    prev_rank = _remember_incident(incident.id, incident.severity)
    if prev_rank is None or incident.severity.rank <= prev_rank:
        return  # unknown baseline (e.g. after restart) or no escalation: stay quiet
    previous = next(s for s in Severity if s.rank == prev_rank)
    await dispatch(render_incident(incident, previous=previous))


async def on_llm_config_changed(payload: Any) -> None:
    """``{"actor", "action": "update" | "reset", "changes": {field: audit-safe text}}`` from ``PUT/DELETE /llm/config``."""
    if not isinstance(payload, dict):
        return
    changes = payload.get("changes")
    await dispatch(
        render_llm_config_change(
            actor=str(payload.get("actor") or ""),
            action=str(payload.get("action") or "update"),
            changes=changes if isinstance(changes, dict) else {},
        )
    )


async def _group_scope(action: ResponseAction) -> tuple[str, str] | None:
    """The campaign (ADR-0008 C, from the alert that triggered the proposal) or else the incident this approval request
    belongs to; None when it has neither (such a request is always sent on its own)."""
    async with session_scope() as session:
        alert = await session.get(AlertRow, action.alert_id) if action.alert_id else None
        campaign = (alert.entities or {}).get("campaign") if alert is not None else None
        if isinstance(campaign, str) and campaign:
            return "campaign", campaign
        incident_id = action.incident_id or (alert.incident_id if alert is not None else None)
    return ("incident", incident_id) if incident_id else None


async def _enter_group(scope: tuple[str, str], action_id: str, window: float) -> tuple[bool, list[str]]:
    """Register a pending approval request. Returns ``(send_now, overdue)``: ``send_now`` is True when it opens a
    window (the first one of a campaign goes out at once); ``overdue`` are the ids of an elapsed window nobody has
    flushed yet (the periodic job runs every few seconds), to be sent by the caller."""
    key = f"{scope[0]}:{scope[1]}"
    now = time.monotonic()
    async with _group_lock:
        group = _groups.get(key)
        if group is not None and now < group.window_end:
            if len(group.pending) < _GROUP_MAX_PENDING:
                group.pending.append(action_id)
            return False, []
        overdue = group.pending if group is not None else []
        _groups[key] = _ProposalGroup(scope[0], scope[1], now + window)
        while len(_groups) > _MAX_TRACKED:
            _groups.pop(next(iter(_groups)))
        return True, overdue


async def _send_group(scope: str, scope_id: str, action_ids: list[str]) -> list[DeliveryResult]:
    """Notify the approval requests collected in a window - those still waiting for a decision."""
    if not action_ids:
        return []
    async with session_scope() as session:
        rows = (
            (await session.execute(select(ResponseActionRow).where(ResponseActionRow.id.in_(action_ids))))
            .scalars()
            .all()
        )
        order = {aid: i for i, aid in enumerate(action_ids)}
        waiting = sorted(
            (ResponseAction.model_validate(r) for r in rows if r.status == ActionStatus.PROPOSED.value),
            key=lambda a: order[a.id],
        )
    if not waiting:
        return []  # approved / rejected while we waited: nothing left to ask for
    if len(waiting) == 1:
        return await dispatch(render_action(waiting[0], pending=True))
    return await dispatch(render_action_group(waiting, scope=scope, scope_id=scope_id))  # type: ignore[arg-type]


async def on_action_proposed(payload: Any) -> None:
    s = get_settings().notify
    if not s.notify_action_proposals:
        return
    action = _coerce(ResponseAction, payload)
    # Policy may have auto-approved it by the time this handler runs: re-read the current status.
    async with session_scope() as session:
        row = await session.get(ResponseActionRow, action.id)
        if row is not None:
            action = ResponseAction.model_validate(row)
    pending = action.status is ActionStatus.PROPOSED
    overdue: list[str] = []
    scope: tuple[str, str] | None = None
    if pending and s.proposal_group_seconds > 0:
        _ensure_loop()
        scope = await _group_scope(action)
        if scope is not None:
            send_now, overdue = await _enter_group(scope, action.id, float(s.proposal_group_seconds))
            if not send_now:
                return  # collected: the periodic job sends the group when its window ends
    await dispatch(render_action(action, pending=pending))
    if overdue and scope is not None:
        await _send_group(scope[0], scope[1], overdue)


@periodic("notify.proposal_groups", 10.0, initial_delay=10.0)
async def flush_proposal_groups() -> None:
    """Send the approval requests collected in finished windows as one message each (issue #188). Never raises."""
    if not _groups:
        return
    _ensure_loop()
    window = float(get_settings().notify.proposal_group_seconds)
    now = time.monotonic()
    due: list[tuple[str, str, list[str]]] = []
    async with _group_lock:
        for key, group in list(_groups.items()):
            if now < group.window_end:
                continue
            if group.pending:
                due.append((group.scope, group.scope_id, group.pending))
                # A new window starts: the next request of this campaign is collected again (at most one message
                # per window and campaign), instead of an immediate one for every later proposal.
                _groups[key] = _ProposalGroup(group.scope, group.scope_id, now + window)
            else:
                del _groups[key]
    for scope, scope_id, ids in due:
        try:
            await _send_group(scope, scope_id, ids)
        except Exception:
            log.exception("sending a grouped approval request failed")


@on_shutdown
async def _flush_groups_on_shutdown() -> None:
    """Do not drop collected approval requests when the server stops (best effort, bounded)."""
    _ensure_loop()
    async with _group_lock:
        due = [(g.scope, g.scope_id, g.pending) for g in _groups.values() if g.pending]
        _groups.clear()
    for scope, scope_id, ids in due:
        try:
            await asyncio.wait_for(_send_group(scope, scope_id, ids), timeout=15.0)
        except Exception:
            log.warning("grouped approval request not sent at shutdown (the proposals are still in the UI)")


@on_startup
async def _subscribe() -> None:
    bus.subscribe("alert.created", on_alert_created)
    # Audit #74: a merged alert whose severity went up (dedupe lets a higher severity through the window).
    bus.subscribe("alert.escalated", on_alert_created)
    bus.subscribe("incident.created", on_incident_created)
    bus.subscribe("incident.updated", on_incident_updated)
    bus.subscribe("action.proposed", on_action_proposed)
    bus.subscribe("llm.config.changed", on_llm_config_changed)


# ---------------------------------------------------------------- used by the respond "notify" executor


async def send_action_notice(
    *,
    action_id: str,
    target: str,
    incident_id: str | None,
    alert_id: str | None,
    channel_id: str | None = None,
) -> list[DeliveryResult]:
    """Explicit, human-approved page: ignores thresholds and dedup. Raises DeliveryError if nothing was sent."""
    n = render_action_notice(action_id=action_id, target=target, incident_id=incident_id, alert_id=alert_id)
    results = await dispatch(n, respect_threshold=False, respect_dedup=False, channel_id=channel_id)
    if not results:
        raise DeliveryError("no enabled notification channel matched")
    if not any(r.ok for r in results):
        raise DeliveryError("; ".join(f"{r.channel_id}: {r.error}" for r in results))
    return results


# ---------------------------------------------------------------- CRUD (routes/notify.py)


class ChannelPatch(BaseModel):
    name: str | None = None
    config: dict[str, Any] | None = None
    min_severity: Severity | None = None
    enabled: bool | None = None


def _public(row: NotificationChannelRow) -> NotificationChannel:
    kind = ChannelKind(row.kind)
    return NotificationChannel(
        id=row.id,
        created_at=row.created_at,
        kind=kind,
        name=row.name,
        config=mask_config(kind, dict(row.config or {})),
        min_severity=Severity(row.min_severity),
        enabled=row.enabled,
    )


async def list_channels() -> list[NotificationChannel]:
    async with session_scope() as session:
        rows = (
            (
                await session.execute(
                    select(NotificationChannelRow).order_by(NotificationChannelRow.created_at)
                )
            )
            .scalars()
            .all()
        )
        return [_public(r) for r in rows]


async def create_channel(body: NotificationChannelIn, *, actor: str) -> NotificationChannel:
    config = validate_config(body.kind, body.config)
    row = NotificationChannelRow(
        id=new_id(),
        kind=body.kind.value,
        name=body.name[:128],
        config=config,
        min_severity=body.min_severity.value,
        enabled=body.enabled,
        created_at=utcnow(),
    )
    async with session_scope() as session:
        session.add(row)
        await record_audit(
            actor,
            "notify.channel_create",
            target=row.id,
            details={"kind": row.kind, "name": row.name, "destination": destination_label(body.kind, config)},
            session=session,
        )
    return _public(row)


async def update_channel(channel_id: str, patch: ChannelPatch, *, actor: str) -> NotificationChannel:
    async with session_scope() as session:
        row = await session.get(NotificationChannelRow, channel_id)
        if row is None:
            raise ChannelNotFound(channel_id)
        kind = ChannelKind(row.kind)
        changed: list[str] = []
        details: dict[str, Any] = {}
        if patch.config is not None:
            before = destination_label(kind, dict(row.config or {}))
            row.config = validate_config(kind, merge_masked(kind, patch.config, dict(row.config or {})))
            changed.append("config")
            after = destination_label(kind, row.config)
            if after != before:
                # Audit #118: a destination change is what moves stored secrets elsewhere; keep both ends.
                details["destination"] = {"before": before, "after": after}
        if patch.name is not None:
            row.name = patch.name[:128]
            changed.append("name")
        if patch.min_severity is not None:
            row.min_severity = patch.min_severity.value
            changed.append("min_severity")
        if patch.enabled is not None:
            row.enabled = patch.enabled
            changed.append("enabled")
        await record_audit(
            actor,
            "notify.channel_update",
            target=row.id,
            details={"fields": changed, **details},
            session=session,
        )
        return _public(row)


async def delete_channel(channel_id: str, *, actor: str) -> None:
    async with session_scope() as session:
        row = await session.get(NotificationChannelRow, channel_id)
        if row is None:
            raise ChannelNotFound(channel_id)
        await session.delete(row)
        await record_audit(
            actor,
            "notify.channel_delete",
            target=channel_id,
            details={
                "kind": row.kind,
                "destination": destination_label(ChannelKind(row.kind), dict(row.config or {})),
            },
            session=session,
        )


async def send_channel_test(channel_id: str) -> DeliveryResult:
    """Send a test message through one channel (also the implicit ``default``), ignoring threshold/dedup."""
    settings = get_settings().notify
    if channel_id == DEFAULT_CHANNEL_ID:
        target = _implicit_default(settings)
    else:
        async with session_scope() as session:
            row = await session.get(NotificationChannelRow, channel_id)
            target = (
                ChannelTarget(
                    id=row.id,
                    kind=ChannelKind(row.kind),
                    name=row.name,
                    config=dict(row.config or {}),
                    min_severity=Severity(row.min_severity),
                )
                if row is not None
                else None
            )
    if target is None:
        raise ChannelNotFound(channel_id)
    return await _send(target, render_test(settings), settings)


__all__ = [
    "DEFAULT_CHANNEL_ID",
    "ChannelConfigError",
    "ChannelNotFound",
    "ChannelPatch",
    "DeliveryResult",
    "create_channel",
    "delete_channel",
    "dispatch",
    "list_channels",
    "load_channels",
    "reset_notify_state",
    "send_action_notice",
    "send_channel_test",
    "update_channel",
]
