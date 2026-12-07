"""``tokiwa retention run --dry-run|status|vacuum`` and the SQLite space handling."""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import timedelta
from pathlib import Path

from sqlalchemy import select
from typer.testing import CliRunner

from tokiwa import cli
from tokiwa.config import Settings
from tokiwa.db import session as dbsession
from tokiwa.db.models.telemetry import EventRow
from tokiwa.pipeline.store import store_events
from tokiwa.schemas.events import Event, EventKind
from tokiwa.util import utcnow


async def _seed() -> None:
    dbsession.init_engine()
    try:
        await dbsession.create_all()
        e = Event(id="old", kind=EventKind.HTTP, dataset="gate.http", timestamp=utcnow() - timedelta(days=90))
        e.ingested_at = e.timestamp
        async with dbsession.session_scope() as s:
            await store_events(s, [e], slim=False)
    finally:
        await dbsession.dispose_engine()


async def _count() -> int:
    dbsession.init_engine()
    try:
        async with dbsession.session_scope() as s:
            return len((await s.execute(select(EventRow.id))).scalars().all())
    finally:
        await dbsession.dispose_engine()


def _run(*args: str) -> str:
    result = CliRunner().invoke(cli.app, ["retention", *args])
    assert result.exit_code == 0, result.output
    return result.output


def test_dry_run_previews_and_run_deletes(settings: Settings) -> None:
    asyncio.run(_seed())
    out = _run("run", "--dry-run")
    assert "would remove (dry run)" in out and "delete 1 rows older than 30 d" in out
    assert asyncio.run(_count()) == 1
    out = _run("run")
    assert "removed:" in out and asyncio.run(_count()) == 0
    assert "events=1" in _run("status")


def test_new_sqlite_databases_use_incremental_auto_vacuum(settings: Settings) -> None:
    asyncio.run(_seed())
    path = Path(settings.database.url.split("///", 1)[1])
    con = sqlite3.connect(path)
    try:
        assert con.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
    finally:
        con.close()


def test_vacuum_is_a_dry_run_without_yes_and_converts_with_it(settings: Settings) -> None:
    asyncio.run(_seed())
    assert "dry run" in _run("vacuum")
    assert "done:" in _run("vacuum", "--yes")
