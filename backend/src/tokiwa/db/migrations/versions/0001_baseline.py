"""Baseline: the schema as of 2026-12-03 (main 0aead08), before schema versioning.

Revision ID: 0001
Revises:
Create Date: 2026-12-03

Empty on purpose. A new database is built by ``create_all`` and stamped at head; a database from before
versioning is brought to this state by ``schema_sync`` and then stamped here (tokiwa.db.migrate). The frozen
schema of this revision is tests/fixtures/schema-0001-baseline.sqlite.sql.
"""

from __future__ import annotations

from collections.abc import Sequence

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported; restore a backup")
