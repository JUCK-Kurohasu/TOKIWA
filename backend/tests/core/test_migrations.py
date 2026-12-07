"""Schema versioning (audit #162): fresh / pre-versioning / behind / too new / drifted databases.

The key test is :func:`test_baseline_schema_upgrades_to_the_models`: it loads the schema frozen at revision 0001,
runs every migration and requires every model table / column / index to exist afterwards. A model change that
ships without a migration fails here instead of failing in production on the first query.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from sqlalchemy import text
from typer.testing import CliRunner

from tokiwa.config import Settings
from tokiwa.db import session as dbsession
from tokiwa.db.migrate import (
    BASELINE_REVISION,
    MIGRATIONS_DIR,
    SchemaMismatch,
    SchemaTooNew,
    SchemaUpgradeRequired,
    head_revision,
    last_state,
    script_directory,
)
from tokiwa.db.migrations import helpers

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
BASELINE_SQL = FIXTURES / "schema-0001-baseline.sqlite.sql"
LEGACY_SQL = FIXTURES / "schema-f993282.sqlite.sql"


def _db_path(settings: Settings) -> Path:
    url = settings.database.url
    if not url.startswith("sqlite+aiosqlite:///"):
        pytest.skip("SQLite snapshot test")
    return Path(url.split("sqlite+aiosqlite:///", 1)[1])


def _load(settings: Settings, sql: Path, *, stamp: str | None = None) -> None:
    path = _db_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(sql.read_text())
    if stamp:
        con.execute("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY)")
        con.execute("INSERT INTO alembic_version VALUES (?)", (stamp,))
    con.commit()
    con.close()


async def _revision() -> list[str]:
    async with dbsession.get_engine().connect() as conn:
        return [r[0] for r in await conn.execute(text("SELECT version_num FROM alembic_version"))]


async def test_fresh_database_is_created_and_stamped_at_head(db: None) -> None:
    assert await _revision() == [head_revision()]
    state = last_state()
    assert state is not None and state.revision == head_revision()
    again = await dbsession.create_all()  # a second start changes nothing
    assert again.action == "current"


async def test_pre_versioning_database_is_upgraded_without_manual_steps(settings: Settings) -> None:
    _load(settings, LEGACY_SQL)  # the schema of an install from before the 2026-11 audit fixes
    dbsession.init_engine()
    try:
        state = await dbsession.create_all()  # default auto_upgrade=False: still automatic for this case
        assert state.action == "legacy"
        assert await _revision() == [head_revision()]
    finally:
        await dbsession.dispose_engine()


async def test_baseline_schema_upgrades_to_the_models(settings: Settings) -> None:
    _load(settings, BASELINE_SQL, stamp=BASELINE_REVISION)
    dbsession.init_engine()
    try:
        if head_revision() != BASELINE_REVISION:
            with pytest.raises(SchemaUpgradeRequired) as exc:
                await dbsession.create_all(auto_upgrade=False)
            assert "tokiwa db upgrade" in str(exc.value)
        state = await dbsession.create_all(auto_upgrade=True)  # SchemaMismatch here = a missing migration
        assert state.revision == head_revision()
        assert await _revision() == [head_revision()]
        async with dbsession.get_engine().connect() as conn:
            from tokiwa.db.base import Base

            for table in Base.metadata.sorted_tables:  # every mapped column is queryable
                await conn.execute(table.select().limit(1))
    finally:
        await dbsession.dispose_engine()


async def test_unknown_revision_refuses_to_start(db: None) -> None:
    async with dbsession.get_engine().begin() as conn:
        await conn.execute(text("UPDATE alembic_version SET version_num = '9999'"))
    with pytest.raises(SchemaTooNew) as exc:
        await dbsession.create_all(auto_upgrade=True)  # never "upgrades" past code that does not know it
    assert "9999" in str(exc.value) and "newer TOKIWA" in str(exc.value)


async def test_missing_index_is_reported(db: None) -> None:
    async with dbsession.get_engine().begin() as conn:
        await conn.execute(text("DROP INDEX ix_events_campaign_id"))
    with pytest.raises(SchemaMismatch) as exc:
        await dbsession.create_all()
    assert "index ix_events_campaign_id" in exc.value.missing


async def test_helpers_add_only_what_is_missing(db: None) -> None:
    async with dbsession.get_engine().begin() as conn:
        await conn.execute(text("CREATE TABLE demo_helpers (id INTEGER PRIMARY KEY)"))

        def _run(sync_conn):  # type: ignore[no-untyped-def]
            ctx = MigrationContext.configure(sync_conn, opts={"render_as_batch": True})
            with Operations.context(ctx):
                first = helpers.add_column("demo_helpers", sa.Column("note", sa.String(10), nullable=True))
                second = helpers.add_column("demo_helpers", sa.Column("note", sa.String(10), nullable=True))
                idx1 = helpers.create_index("ix_demo_helpers_note", "demo_helpers", ["note"])
                idx2 = helpers.create_index("ix_demo_helpers_note", "demo_helpers", ["note"])
            return first, second, idx1, idx2

        assert await conn.run_sync(_run) == (True, False, True, False)
        await conn.execute(text("DROP TABLE demo_helpers"))


def test_migration_scripts_ship_with_the_package() -> None:
    assert (MIGRATIONS_DIR / "env.py").is_file()
    assert (MIGRATIONS_DIR / "script.py.mako").is_file()
    script = script_directory()
    assert len(script.get_heads()) == 1, "migrations must form one line (merge branches)"
    revisions = list(script.walk_revisions())
    assert revisions[-1].revision == BASELINE_REVISION and revisions[-1].down_revision is None
    for rev in revisions:
        # "0003", or "0003_<lane>" while parallel lanes are merged (renumbered to plain digits afterwards)
        assert rev.revision[:4].isdigit() and rev.revision[4:5] in ("", "_"), rev.revision


def test_db_status_cli_reports_without_creating_the_database(settings: Settings) -> None:
    from tokiwa.cli import app

    path = _db_path(settings)
    assert not path.exists()
    result = CliRunner().invoke(app, ["db", "status", "--json"])
    assert result.exit_code == 0, result.output
    assert '"status": "empty"' in result.output
    assert not path.exists()  # read-only: no SQLite file appears
