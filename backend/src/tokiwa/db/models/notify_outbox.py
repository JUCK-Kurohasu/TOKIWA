"""Notification outbox (issue #199): important notifications that no channel accepted yet.

A row holds only what is needed to send again: which channel (by id - the webhook URL / SMTP password are resolved
from the channel's current configuration at send time, never copied here) and the notification exactly as it was
rendered for the channel (already masked / truncated / defanged by ``tokiwa.notify.render``).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from tokiwa.db.base import Base, IdMixin, TimestampMixin


class NotifyOutboxRow(IdMixin, TimestampMixin, Base):
    __tablename__ = "notify_outbox"

    # pending: will be retried at next_attempt_at / sent / failed: gave up (or not retryable) / cancelled: channel deleted
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    # Channel id (``default`` = notify.default_webhook_url). Deliberately no URL / host / credentials.
    channel_id: Mapped[str] = mapped_column(String(64), index=True)
    channel_kind: Mapped[str] = mapped_column(String(16), default="")
    channel_name: Mapped[str] = mapped_column(String(128), default="")
    # ``scheme://host:port`` of the destination when it was queued (audit trail; no path, so no webhook token).
    destination: Mapped[str] = mapped_column(String(300), default="")
    notification_kind: Mapped[str] = mapped_column(String(16), default="action")
    severity: Mapped[str] = mapped_column(String(16), default="high")
    title: Mapped[str] = mapped_column(String(300), default="")
    # The response action this is about (approval requests); a grouped message carries the first one.
    action_id: Mapped[str | None] = mapped_column(String(64), default=None, index=True)
    # Notification.model_dump(mode="json") - same masking / truncation as a message sent at once.
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)
    attempts: Mapped[int] = mapped_column(Integer, default=1)
    next_attempt_at: Mapped[datetime | None] = mapped_column(default=None, index=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(default=None)
    # Retrying stops at this time (created_at + notify.outbox_give_up_hours).
    expires_at: Mapped[datetime | None] = mapped_column(default=None)
    sent_at: Mapped[datetime | None] = mapped_column(default=None)
    # DeliveryError message of the last attempt (safe to display: never URL path / credentials).
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
