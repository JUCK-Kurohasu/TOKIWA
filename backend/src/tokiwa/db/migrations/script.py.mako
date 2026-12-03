"""${message}

Revision ID: ${up_revision}
Revises: ${down_revision | comma,n}
Create Date: ${create_date}

Additive steps must be idempotent (helpers.add_column / create_index / create_table add only what is
missing): on a database from before schema versioning, schema_sync may already have added them.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from tokiwa.db.migrations import helpers
${imports if imports else ""}
revision: str = ${repr(up_revision)}
down_revision: str | None = ${repr(down_revision)}
branch_labels: str | Sequence[str] | None = ${repr(branch_labels)}
depends_on: str | Sequence[str] | None = ${repr(depends_on)}


def upgrade() -> None:
    ${upgrades if upgrades else "pass"}


def downgrade() -> None:
    # Downgrades are not supported: restore the backup taken before `tokiwa db upgrade`.
    raise NotImplementedError("downgrade is not supported; restore a backup")
