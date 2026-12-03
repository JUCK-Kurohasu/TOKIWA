"""API tokens: client network binding and the last client address (audit #40).

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-03
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from tokiwa.db.migrations import helpers

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Nullable: existing tokens stay usable from any address (NULL = no binding).
    helpers.add_column("api_tokens", sa.Column("allowed_cidrs", sa.JSON(none_as_null=True), nullable=True))
    helpers.add_column("api_tokens", sa.Column("last_used_ip", sa.String(64), nullable=True))


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported; restore a backup")
