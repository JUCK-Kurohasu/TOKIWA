"""Assets: ``protected_from_block`` flag (audit #217).

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-07
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from tokiwa.db.migrations import helpers

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # NOT NULL with a server default: existing assets stay unprotected (the flag is opt-in).
    helpers.add_column(
        "assets",
        sa.Column("protected_from_block", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported; restore a backup")
