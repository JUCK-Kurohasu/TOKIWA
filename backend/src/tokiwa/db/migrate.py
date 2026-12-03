"""Schema versioning with Alembic (ADR-0002, audit #162).

Why: ``create_all`` only creates missing tables. Before this module an upgrade that changed an existing table
started fine, answered ``/health`` ok and then failed in whichever API touched the changed table (a users column
broke every login). The database now carries a revision (table ``alembic_version``) and the server checks it
before it serves anything.

What happens at startup (:func:`ensure_schema`, called by :func:`tokiwa.db.session.create_all`):

========================================  ==========================================================================
database                                  action
========================================  ==========================================================================
no TOKIWA tables                          ``create_all`` from the current models, then stamp ``head`` (Alembic's
                                          documented way to build an up-to-date database from scratch)
TOKIWA tables but no ``alembic_version``  a database from before migrations: add missing tables / nullable columns
(pre-Alembic)                             / indexes as before (``schema_sync``), stamp the baseline ``0001`` and run
                                          the migrations after it. Automatic, as upgrades were until now
stamped at ``head``                       nothing to do
stamped at an older revision              refuse to start (:class:`SchemaUpgradeRequired`) unless
                                          ``database.auto_upgrade`` is true: back up, then ``tokiwa db upgrade``
stamped at a revision this code does not  always refuse (:class:`SchemaTooNew`): a newer TOKIWA migrated the
know                                      database; running older code on it is what #162 was about
========================================  ==========================================================================

After that, every table / column / index of the models must exist (:func:`missing_schema`), otherwise
:class:`SchemaMismatch` lists what is missing (a hand-edited database, or a model change shipped without a
migration).

Rule for model authors: a change to an existing table needs a revision in ``tokiwa/db/migrations/versions``
(``tokiwa db revision -m "..."``). Write additive steps with :mod:`tokiwa.db.migrations.helpers` (add only if
missing): on the pre-Alembic path ``schema_sync`` may already have added the column before your migration runs.
``tests/core/test_migrations.py`` upgrades the frozen baseline schema to ``head`` and fails on anything missing.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

# Alembic logs every plugin it loads, at import time, at INFO; only the migrations themselves are worth a line.
logging.getLogger("alembic.runtime.plugins").setLevel(logging.WARNING)

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from alembic.runtime.migration import MigrationContext  # noqa: E402
from alembic.script import ScriptDirectory  # noqa: E402
from sqlalchemy import MetaData, inspect  # noqa: E402
from sqlalchemy.engine import Connection  # noqa: E402

log = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
BASELINE_REVISION = "0001"
VERSION_TABLE = "alembic_version"


class SchemaError(RuntimeError):
    """The database schema does not fit this TOKIWA version; the server must not start on it."""


class SchemaUpgradeRequired(SchemaError):
    def __init__(self, current: Iterable[str], head: str, pending: list[str]) -> None:
        self.current = tuple(current)
        self.head = head
        self.pending = pending
        super().__init__(
            f"the database schema is at revision {', '.join(self.current) or '-'}, this TOKIWA needs {head} "
            f"(pending: {', '.join(pending)}). Back up the database, then run `tokiwa db upgrade` "
            "(or set TOKIWA_DATABASE__AUTO_UPGRADE=true to upgrade at startup)."
        )


class SchemaTooNew(SchemaError):
    def __init__(self, current: Iterable[str], head: str) -> None:
        self.current = tuple(current)
        self.head = head
        super().__init__(
            f"the database schema is at revision {', '.join(self.current)}, which this TOKIWA does not know "
            f"(its newest is {head}). A newer TOKIWA migrated this database: run that version, or restore the "
            "backup taken before the upgrade. Downgrades are not supported."
        )


class SchemaMismatch(SchemaError):
    def __init__(self, missing: list[str]) -> None:
        self.missing = missing
        shown = ", ".join(missing[:20]) + (f" (+{len(missing) - 20} more)" if len(missing) > 20 else "")
        super().__init__(
            f"the database is missing parts of the schema this TOKIWA expects: {shown}. The database was edited "
            "by hand or a model change shipped without a migration. Restore a backup or report a bug."
        )


@dataclass
class SchemaState:
    """What :func:`ensure_schema` found and did (``/health`` shows ``revision`` / ``head`` to signed-in users)."""

    revision: str | None
    head: str
    action: str  # created | legacy | current | upgraded | checked
    applied: list[str] = field(default_factory=list)

    @property
    def current(self) -> bool:
        return self.revision == self.head


_state: SchemaState | None = None


def remember(state: SchemaState | None) -> None:
    global _state
    _state = state


def last_state() -> SchemaState | None:
    return _state


def alembic_config(connection: Connection | None = None) -> Config:
    """A programmatic Alembic config (no alembic.ini): the scripts ship inside the package."""
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.set_main_option("file_template", "%%(rev)s_%%(slug)s")
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def script_directory() -> ScriptDirectory:
    return ScriptDirectory.from_config(alembic_config())


def head_revision() -> str:
    head = script_directory().get_current_head()
    if head is None:  # pragma: no cover - the baseline always exists
        raise SchemaError("no migration scripts found")
    return head


def current_revisions(conn: Connection) -> tuple[str, ...]:
    return tuple(MigrationContext.configure(conn).get_current_heads())


def pending_revisions(current: Iterable[str], head: str | None = None) -> list[str]:
    """Revision ids between ``current`` and ``head``, oldest first."""
    script = script_directory()
    head = head or head_revision()
    cur = tuple(current)
    revs = list(script.iterate_revisions(head, cur[0] if cur else "base"))
    return [r.revision for r in reversed(revs)]


def missing_schema(conn: Connection, metadata: MetaData) -> list[str]:
    """Tables, columns and named indexes of ``metadata`` that the database lacks (types are not compared)."""
    insp = inspect(conn)
    tables = set(insp.get_table_names())
    missing: list[str] = []
    for table in metadata.sorted_tables:
        if table.name not in tables:
            missing.append(f"table {table.name}")
            continue
        have = {c["name"] for c in insp.get_columns(table.name)}
        missing += [f"column {table.name}.{c.name}" for c in table.columns if c.name not in have]
        have_idx = {i["name"] for i in insp.get_indexes(table.name)}
        missing += [f"index {i.name}" for i in table.indexes if i.name and i.name not in have_idx]
    return missing


def upgrade(conn: Connection, target: str = "head") -> None:
    command.upgrade(alembic_config(conn), target)


def ensure_schema(conn: Connection, metadata: MetaData, *, auto_upgrade: bool) -> SchemaState:
    """Create, stamp or check the schema (table in the module docstring). Raises :class:`SchemaError`."""
    from tokiwa.db.schema_sync import sync_additive

    head = head_revision()
    tables = set(inspect(conn).get_table_names())
    app_tables = {t.name for t in metadata.sorted_tables} & tables
    current = current_revisions(conn) if VERSION_TABLE in tables else ()

    if not app_tables:
        # Empty database (install_guard has already refused an *installed* system on an empty one).
        metadata.create_all(conn)
        MigrationContext.configure(conn).stamp(script_directory(), "head")
        state = SchemaState(revision=head, head=head, action="created")
    elif not current:
        metadata.create_all(conn)
        executed = sync_additive(conn, metadata)
        MigrationContext.configure(conn).stamp(script_directory(), BASELINE_REVISION)
        applied = pending_revisions((BASELINE_REVISION,), head)
        upgrade(conn, "head")
        log.warning(
            "database from before schema versioning: brought up to date in place (%d additive change(s)), "
            "stamped %s and upgraded to %s",
            len(executed),
            BASELINE_REVISION,
            head,
        )
        state = SchemaState(revision=head, head=head, action="legacy", applied=applied)
    else:
        known = {rev.revision for rev in script_directory().walk_revisions()}
        if any(r not in known for r in current):
            raise SchemaTooNew(current, head)
        if current != (head,):
            pending = pending_revisions(current, head)
            if not auto_upgrade:
                raise SchemaUpgradeRequired(current, head, pending)
            log.warning("upgrading the database schema %s -> %s: %s", ",".join(current), head, pending)
            upgrade(conn, "head")
            state = SchemaState(revision=head, head=head, action="upgraded", applied=pending)
        else:
            state = SchemaState(revision=head, head=head, action="current")

    missing = missing_schema(conn, metadata)
    if missing:
        raise SchemaMismatch(missing)
    return state


def inspect_schema(conn: Connection, metadata: MetaData) -> dict[str, object]:
    """Read-only status for ``tokiwa db status`` (never creates, stamps or upgrades anything)."""
    head = head_revision()
    tables = set(inspect(conn).get_table_names())
    app_tables = {t.name for t in metadata.sorted_tables} & tables
    current = current_revisions(conn) if VERSION_TABLE in tables else ()
    known = {rev.revision for rev in script_directory().walk_revisions()}
    out: dict[str, object] = {"head": head, "current": list(current), "pending": [], "missing": []}
    if not app_tables:
        out["status"] = "empty"
    elif not current:
        out["status"] = "unversioned"  # pre-Alembic: the next start (or `tokiwa db upgrade`) stamps it
    elif any(r not in known for r in current):
        out["status"] = "too_new"
    elif current != (head,):
        out["status"] = "pending"
        out["pending"] = pending_revisions(current, head)
    else:
        missing = missing_schema(conn, metadata)
        out["missing"] = missing
        out["status"] = "mismatch" if missing else "current"
    return out
