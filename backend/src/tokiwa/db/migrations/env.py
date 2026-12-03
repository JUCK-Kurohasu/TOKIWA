"""Alembic environment. Run through ``tokiwa db ...`` / :mod:`tokiwa.db.migrate`, which pass a connection.

There is no alembic.ini and no offline (SQL script) mode: the scripts ship inside the package and always run
on the connection TOKIWA opened, inside its transaction.
"""

from __future__ import annotations

from alembic import context

from tokiwa.db import models  # noqa: F401  - registers every model on Base.metadata
from tokiwa.db.base import Base

config = context.config
connection = config.attributes.get("connection")
if connection is None:
    raise RuntimeError("run migrations with `tokiwa db upgrade` (no alembic.ini / offline mode)")

context.configure(
    connection=connection,
    target_metadata=Base.metadata,
    # SQLite cannot ALTER most things in place; batch mode rebuilds the table instead.
    render_as_batch=connection.dialect.name == "sqlite",
    compare_type=False,
)
with context.begin_transaction():
    context.run_migrations()
