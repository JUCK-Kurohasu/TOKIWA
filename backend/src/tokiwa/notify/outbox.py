"""Notification outbox (issue #199): approval requests must not be lost because a channel hiccuped.

Why: Slack / Discord / webhooks / SMTP answer 429, time out or return 5xx now and then. For alert traffic that is
acceptable (the digest and the UI cover it), but an approval request (``action.proposed``) that never arrives means a
human cannot approve and the response stalls. So a notification marked ``reliable`` that a channel did not accept is
kept here and a periodic job sends it again: exponential back-off with jitter, until ``notify.outbox_give_up_hours``
(24 h) have passed, then it is recorded as ``failed`` (audit entry ``notify.outbox_failed``) and stays listed at
``GET /api/v1/notify/outbox``.

What is stored: the channel *id* and the notification as it was rendered for sending (control characters removed,
lengths capped, IP addresses hidden when ``notify.include_source_ip`` is off ...). No webhook URL (a Slack URL is a
secret), no header, no SMTP password: the destination is resolved from the channel's current configuration at send time,
so a rotated URL is picked up and a deleted channel cancels its rows.

Delivery is at-least-once: a request that timed out may have been delivered anyway and then arrives twice.
"""

from __future__ import annotations

import asyncio
import logging
import random
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from tokiwa.audit import record_audit
from tokiwa.config import NotifySettings, get_settings
from tokiwa.db.models.notify_outbox import NotifyOutboxRow
from tokiwa.db.session import session_scope
from tokiwa.notify.channels import destination_label
from tokiwa.notify.render import Notification
from tokiwa.runtime import periodic
from tokiwa.schemas.notify_outbox import OutboxItem, OutboxStatus
from tokiwa.util import new_id, utcnow

if TYPE_CHECKING:
    from tokiwa.notify.service import ChannelTarget, DeliveryResult

log = logging.getLogger(__name__)

_BATCH = 50
_JITTER = 0.2
_MAX_ERROR_CHARS = 500
# Never retry a row more often than this, however small the back-off setting is (a misconfiguration must not
# turn the outbox into a hot loop against a rate-limited channel).
_MIN_DELAY_SECONDS = 5.0
_TERMINAL = (OutboxStatus.SENT.value, OutboxStatus.FAILED.value, OutboxStatus.CANCELLED.value)


def backoff_seconds(
    attempts: int,
    settings: NotifySettings,
    *,
    retry_after: float | None = None,
    rng: random.Random | None = None,
) -> float:
    """Delay before the attempt that follows ``attempts`` failed ones: initial * 2^(attempts-1), capped, +-20 % jitter.

    The jitter keeps the rows queued during one outage from all hitting the channel in the same second when it
    recovers. A server's ``Retry-After`` is honoured as a lower bound (the HTTP layer caps it at an hour).
    """
    r = rng or random
    base = min(
        settings.outbox_max_backoff_seconds,
        settings.outbox_initial_backoff_seconds * 2 ** max(0, attempts - 1),
    )
    delay = base * (1.0 + r.uniform(-_JITTER, _JITTER))
    delay = min(delay, settings.outbox_max_backoff_seconds)
    if retry_after is not None:
        delay = max(delay, retry_after)
    return max(_MIN_DELAY_SECONDS, delay)


def _action_id(n: Notification) -> str | None:
    value = n.data.get("action_id")
    if isinstance(value, str) and value:
        return value
    ids = n.data.get("action_ids")
    if isinstance(ids, list) and ids and isinstance(ids[0], str):
        return ids[0]
    return None


async def enqueue(
    target: ChannelTarget,
    n: Notification,
    result: DeliveryResult,
    settings: NotifySettings | None = None,
) -> OutboxStatus | None:
    """Keep ``n`` for ``target`` after a failed first attempt. Returns the row's status (None: not queued).

    Never raises: the caller is a bus handler, and a database error here must not take the rest of the fan-out down.
    """
    s = settings or get_settings().notify
    if not s.outbox_enabled:
        return None
    try:
        now = utcnow()
        expires = now + timedelta(hours=s.outbox_give_up_hours)
        retry = result.retryable
        delay = backoff_seconds(1, s, retry_after=result.retry_after)
        next_at = min(now + timedelta(seconds=delay), expires)
        row = NotifyOutboxRow(
            id=new_id(),
            created_at=now,
            updated_at=now,
            status=OutboxStatus.PENDING.value if retry else OutboxStatus.FAILED.value,
            channel_id=target.id,
            channel_kind=target.kind.value,
            channel_name=target.name[:128],
            destination=destination_label(target.kind, target.config)[:300],
            notification_kind=n.kind,
            severity=n.severity.value,
            title=n.title[:300],
            action_id=_action_id(n),
            payload=n.model_dump(mode="json"),
            attempts=1,
            next_attempt_at=next_at if retry else None,
            last_attempt_at=now,
            expires_at=expires,
            last_error=(result.error or "")[:_MAX_ERROR_CHARS] or None,
        )
        async with session_scope() as session:
            session.add(row)
            if not retry:
                await _audit_failed(session, row)
        return OutboxStatus(row.status)
    except Exception:
        log.exception("could not queue a notification for retry")
        return None


async def _audit_failed(session: AsyncSession, row: NotifyOutboxRow) -> None:
    await record_audit(
        "system",
        "notify.outbox_failed",
        target=row.id,
        details={
            "channel_id": row.channel_id,
            "destination": row.destination,
            "action_id": row.action_id,
            "attempts": row.attempts,
            "error": row.last_error,
        },
        session=session,
    )


# ---------------------------------------------------------------- retry job


async def _claim(row_id: str, old_next: datetime, lease: timedelta, now: datetime) -> bool:
    """Take a due row (another worker / an overlapping run must not send it too). Lease = time to finish one send."""
    async with session_scope() as session:
        res = await session.execute(
            update(NotifyOutboxRow)
            .where(
                NotifyOutboxRow.id == row_id,
                NotifyOutboxRow.status == OutboxStatus.PENDING.value,
                NotifyOutboxRow.next_attempt_at == old_next,
            )
            .values(next_attempt_at=now + lease)
            .execution_options(synchronize_session=False)
        )
        return bool(res.rowcount)  # type: ignore[attr-defined]


async def _finish(
    row_id: str,
    *,
    status: OutboxStatus,
    now: datetime,
    error: str | None,
    next_attempt_at: datetime | None,
    count_attempt: bool = True,
) -> None:
    async with session_scope() as session:
        row = await session.get(NotifyOutboxRow, row_id)
        if row is None:
            return
        row.status = status.value
        if count_attempt:
            row.attempts += 1
            row.last_attempt_at = now
        row.last_error = error[:_MAX_ERROR_CHARS] if error else None
        row.next_attempt_at = next_attempt_at
        if status is OutboxStatus.SENT:
            row.sent_at = now
        elif status is OutboxStatus.FAILED:
            await _audit_failed(session, row)


async def _resend(row_id: str, s: NotifySettings) -> OutboxStatus:
    from tokiwa.notify import service

    async with session_scope() as session:
        row = await session.get(NotifyOutboxRow, row_id)
        if row is None or row.status != OutboxStatus.PENDING.value:
            return OutboxStatus.CANCELLED
        channel_id, payload = row.channel_id, dict(row.payload or {})
        attempts, expires = row.attempts, row.expires_at
    now = utcnow()
    target, deleted = await service.resolve_target(channel_id, s)
    if target is None:
        if deleted:
            await _finish(
                row_id,
                status=OutboxStatus.CANCELLED,
                now=now,
                error="channel was deleted",
                next_attempt_at=None,
                count_attempt=False,
            )
            return OutboxStatus.CANCELLED
        # Disabled for now: an admin may switch it back on before the row expires.
        if expires is not None and now >= expires:
            await _finish(
                row_id,
                status=OutboxStatus.FAILED,
                now=now,
                error="channel is disabled",
                next_attempt_at=None,
                count_attempt=False,
            )
            return OutboxStatus.FAILED
        recheck = now + timedelta(seconds=60)
        await _finish(
            row_id,
            status=OutboxStatus.PENDING,
            now=now,
            error="channel is disabled",
            next_attempt_at=min(recheck, expires) if expires is not None else recheck,
            count_attempt=False,
        )
        return OutboxStatus.PENDING
    try:
        n = Notification.model_validate(payload)
    except ValueError:
        await _finish(
            row_id,
            status=OutboxStatus.FAILED,
            now=now,
            error="stored notification is not readable",
            next_attempt_at=None,
        )
        return OutboxStatus.FAILED
    result = await service.send_one(target, n, s)
    now = utcnow()
    if result.ok:
        await _finish(row_id, status=OutboxStatus.SENT, now=now, error=None, next_attempt_at=None)
        return OutboxStatus.SENT
    if result.retryable and (expires is None or now < expires):
        delay = backoff_seconds(attempts + 1, s, retry_after=result.retry_after)
        nxt = now + timedelta(seconds=delay)
        if expires is not None:
            nxt = min(nxt, expires)  # the last attempt is made at the deadline, not skipped
        await _finish(row_id, status=OutboxStatus.PENDING, now=now, error=result.error, next_attempt_at=nxt)
        return OutboxStatus.PENDING
    await _finish(row_id, status=OutboxStatus.FAILED, now=now, error=result.error, next_attempt_at=None)
    return OutboxStatus.FAILED


async def process_due(settings: NotifySettings | None = None) -> dict[str, int]:
    """Send every due row once (at most one batch). Returns counts by outcome. One bad row does not stop the rest."""
    from tokiwa.notify import service

    s = settings or get_settings().notify
    counts = {"due": 0, "sent": 0, "retry": 0, "failed": 0, "cancelled": 0, "skipped": 0}
    if not s.outbox_enabled:
        return counts
    now = utcnow()
    async with session_scope() as session:
        due = (
            await session.execute(
                select(NotifyOutboxRow.id, NotifyOutboxRow.next_attempt_at)
                .where(
                    NotifyOutboxRow.status == OutboxStatus.PENDING.value,
                    NotifyOutboxRow.next_attempt_at <= now,
                )
                .order_by(NotifyOutboxRow.next_attempt_at, NotifyOutboxRow.id)
                .limit(_BATCH)
            )
        ).all()
    counts["due"] = len(due)
    service.ensure_loop()
    slots = service.send_slots(s.max_concurrent_sends)
    lease = timedelta(seconds=max(120.0, s.http_timeout_seconds * 4 + 30.0))

    async def one(row_id: str, old_next: datetime) -> None:
        async with slots:
            if not await _claim(row_id, old_next, lease, utcnow()):
                counts["skipped"] += 1
                return
            try:
                outcome = await _resend(row_id, s)
            except Exception:
                # Left claimed: it is retried when the lease runs out.
                log.exception("notification outbox: retry of %s crashed", row_id)
                return
        counts["retry" if outcome is OutboxStatus.PENDING else outcome.value] += 1

    await asyncio.gather(*(one(rid, nxt) for rid, nxt in due if nxt is not None))
    await _purge(s)
    return counts


async def _purge(s: NotifySettings) -> None:
    cutoff = utcnow() - timedelta(days=s.outbox_retention_days)
    async with session_scope() as session:
        await session.execute(
            delete(NotifyOutboxRow).where(
                NotifyOutboxRow.status.in_(_TERMINAL), NotifyOutboxRow.updated_at < cutoff
            )
        )


@periodic("notify.outbox", 30.0, initial_delay=30.0, enabled=lambda st: st.notify.outbox_enabled)
async def retry_outbox() -> None:
    """Send the approval requests that no channel accepted yet (issue #199). Never raises."""
    try:
        counts = await process_due()
    except Exception:
        log.exception("notification outbox run failed")
        return
    if counts["due"]:
        log.info("notification outbox: %s", counts)


# ---------------------------------------------------------------- listing (API)

UNREACHED = (OutboxStatus.PENDING.value, OutboxStatus.FAILED.value)


def list_statement(status: str) -> Any:
    """``unreached`` (default: pending + failed), one status, or ``all``; newest first."""
    stmt = select(NotifyOutboxRow)
    if status == "unreached":
        stmt = stmt.where(NotifyOutboxRow.status.in_(UNREACHED))
    elif status != "all":
        stmt = stmt.where(NotifyOutboxRow.status == status)
    return stmt.order_by(NotifyOutboxRow.created_at.desc(), NotifyOutboxRow.id.desc())


def to_item(row: NotifyOutboxRow) -> OutboxItem:
    return OutboxItem.model_validate(row)
