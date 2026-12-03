"""``tokiwa db`` — schema versioning (audit #162, ADR-0002).

tokiwa db status                  current / newest revision, pending migrations (read-only; exit 1 if not current)
tokiwa db upgrade                 run pending migrations (take a backup first)
tokiwa db revision -m "..."       new migration script (developers; --autogenerate diffs the configured DB)
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated, Any

import typer

app = typer.Typer(help="Database schema: status, upgrade, new migrations", no_args_is_help=True)

EXIT_NOT_CURRENT = 1
EXIT_REFUSED = 2


def _sqlite_missing() -> bool:
    """True when the configured SQLite file does not exist (opening it would create it)."""
    from tokiwa.config import get_settings

    url = get_settings().database.url
    prefix = "sqlite+aiosqlite:///"
    return url.startswith(prefix) and not Path(url[len(prefix) :]).exists()


async def _status() -> dict[str, Any]:
    from tokiwa.db import models  # noqa: F401
    from tokiwa.db.base import Base
    from tokiwa.db.migrate import head_revision, inspect_schema
    from tokiwa.db.session import dispose_engine, init_engine

    if _sqlite_missing():  # read-only: do not create the file
        return {"status": "empty", "head": head_revision(), "current": [], "pending": [], "missing": []}
    engine = init_engine()
    try:
        async with engine.connect() as conn:
            return await conn.run_sync(inspect_schema, Base.metadata)
    finally:
        await dispose_engine()


@app.command("status")
def status_cmd(
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Show the schema revision of the configured database. Changes nothing."""
    from tokiwa.cli import _setup_logging

    _setup_logging()
    info = asyncio.run(_status())
    if as_json:
        typer.echo(json.dumps(info, indent=2))
    else:
        typer.echo(f"status:  {info['status']}")
        typer.echo(f"current: {', '.join(info['current']) or '-'}")
        typer.echo(f"newest:  {info['head']}")
        if info["pending"]:
            typer.echo(f"pending: {', '.join(info['pending'])}")
            typer.echo("run `tokiwa db upgrade` after taking a backup")
        if info["missing"]:
            typer.echo(f"missing: {', '.join(info['missing'])}")
        if info["status"] == "unversioned":
            typer.echo(
                "a database from before schema versioning: the next start (or `tokiwa db upgrade`) stamps it"
            )
        if info["status"] == "too_new":
            typer.echo("a newer TOKIWA migrated this database: run that version or restore a backup")
    if info["status"] in ("too_new", "mismatch"):
        raise typer.Exit(EXIT_REFUSED)
    if info["status"] not in ("current", "empty"):
        raise typer.Exit(EXIT_NOT_CURRENT)


async def _upgrade() -> dict[str, Any]:
    from tokiwa.db import install_guard
    from tokiwa.db.session import create_all, dispose_engine, init_engine

    engine = init_engine()
    try:
        await install_guard.check_before_schema(
            engine
        )  # #160: never "upgrade" an installed system's empty DB
        state = await create_all(auto_upgrade=True)
        await install_guard.mark_if_installed(engine)
        return {"action": state.action, "revision": state.revision, "applied": state.applied}
    finally:
        await dispose_engine()


@app.command("upgrade")
def upgrade_cmd() -> None:
    """Bring the database to the newest schema revision. Back up the database (and secret.key) first."""
    from tokiwa.cli import _setup_logging
    from tokiwa.db.install_guard import EmptyDatabaseError
    from tokiwa.db.migrate import SchemaError

    _setup_logging()
    try:
        result = asyncio.run(_upgrade())
    except (SchemaError, EmptyDatabaseError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_REFUSED) from None
    applied = result["applied"]
    typer.echo(
        f"{result['action']}: now at {result['revision']}"
        + (f" (applied {', '.join(applied)})" if applied else "")
    )


async def _revision(message: str, autogenerate: bool) -> None:
    from alembic import command

    from tokiwa.db.migrate import alembic_config, script_directory
    from tokiwa.db.session import dispose_engine, init_engine

    numbers = [int(r.revision) for r in script_directory().walk_revisions() if r.revision.isdigit()]
    rev_id = f"{(max(numbers) if numbers else 0) + 1:04d}"
    engine = init_engine()
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                lambda c: command.revision(
                    alembic_config(c), message=message, autogenerate=autogenerate, rev_id=rev_id
                )
            )
    finally:
        await dispose_engine()


@app.command("revision")
def revision_cmd(
    message: Annotated[str, typer.Option("-m", "--message", help="What the migration does.")],
    autogenerate: Annotated[
        bool,
        typer.Option(
            "--autogenerate",
            help="Diff the configured database against the models (point it at a dev DB at the newest revision).",
        ),
    ] = False,
) -> None:
    """Create a migration script in tokiwa/db/migrations/versions (for TOKIWA developers)."""
    asyncio.run(_revision(message, autogenerate))
