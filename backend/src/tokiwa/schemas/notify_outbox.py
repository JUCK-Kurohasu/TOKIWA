"""Notification outbox as shown by ``GET /api/v1/notify/outbox`` (issue #199)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from tokiwa.schemas.common import ORMModel


class OutboxStatus(StrEnum):
    PENDING = "pending"  # kept for retry; the next attempt is at ``next_attempt_at``
    SENT = "sent"  # delivered by a retry
    FAILED = (
        "failed"  # given up (not retryable, or ``expires_at`` passed): nobody was reached by this message
    )
    CANCELLED = "cancelled"  # its channel was deleted


class OutboxItem(ORMModel):
    """One notification that did not reach one channel at the first attempt.

    No webhook URL, host path, header or password is ever included: only the channel id / name / kind and the
    ``scheme://host:port`` of the destination.
    """

    id: str
    created_at: datetime
    updated_at: datetime
    status: OutboxStatus
    channel_id: str
    channel_kind: str
    channel_name: str
    destination: str
    notification_kind: str
    severity: str
    title: str
    action_id: str | None = None
    attempts: int
    next_attempt_at: datetime | None = None
    last_attempt_at: datetime | None = None
    # Retrying stops here (created_at + notify.outbox_give_up_hours).
    expires_at: datetime | None = None
    sent_at: datetime | None = None
    last_error: str | None = None
