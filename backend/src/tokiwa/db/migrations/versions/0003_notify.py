"""Notification outbox: retry queue for approval requests no channel accepted (issue #199).

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-07
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from tokiwa.db.migrations import helpers

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    created = helpers.create_table(
        "notify_outbox",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("channel_id", sa.String(64), nullable=False),
        sa.Column("channel_kind", sa.String(16), nullable=False),
        sa.Column("channel_name", sa.String(128), nullable=False),
        sa.Column("destination", sa.String(300), nullable=False),
        sa.Column("notification_kind", sa.String(16), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("action_id", sa.String(64), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
    )
    if created:
        for name, col in (
            ("ix_notify_outbox_created_at", "created_at"),
            ("ix_notify_outbox_status", "status"),
            ("ix_notify_outbox_channel_id", "channel_id"),
            ("ix_notify_outbox_action_id", "action_id"),
            ("ix_notify_outbox_next_attempt_at", "next_attempt_at"),
        ):
            helpers.create_index(name, "notify_outbox", [col])


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported; restore a backup")
