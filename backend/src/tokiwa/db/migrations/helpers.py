"""Idempotent schema steps for migration scripts.

Why: a database from before schema versioning is first brought up to date by ``schema_sync`` (adds every
missing nullable column / index of the *current* models), then stamped at the baseline, then upgraded. A later
migration that adds the same column must therefore skip it instead of failing with "duplicate column".
"""

from __future__ import annotations

from typing import Any

import sqlalchemy as sa
from alembic import op


def _inspector() -> sa.Inspector:
    return sa.inspect(op.get_bind())


def has_table(table: str) -> bool:
    return table in _inspector().get_table_names()


def has_column(table: str, column: str) -> bool:
    return column in {c["name"] for c in _inspector().get_columns(table)}


def has_index(table: str, index: str) -> bool:
    return index in {i["name"] for i in _inspector().get_indexes(table)}


def add_column(table: str, column: sa.Column[Any]) -> bool:
    """Add ``column`` to ``table`` unless it exists. Returns whether it was added."""
    if has_column(table, column.name):
        return False
    with op.batch_alter_table(table) as batch:
        batch.add_column(column)
    return True


def create_index(name: str, table: str, columns: list[str], *, unique: bool = False) -> bool:
    if has_index(table, name):
        return False
    op.create_index(name, table, columns, unique=unique)
    return True


def create_table(name: str, *columns: Any, **kw: Any) -> bool:
    if has_table(name):
        return False
    op.create_table(name, *columns, **kw)
    return True
