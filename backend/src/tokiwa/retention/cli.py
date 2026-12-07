"""``tokiwa retention run|status|vacuum`` (audit #80).

``run --dry-run`` is the way to see what the purge would remove before it does (the periodic job's first run is
delayed for the same reason). Without ``--dry-run`` it purges now, without the start delay, with the same protected
set. Every real run is audited as actor ``retention``.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
from typing import Any

import typer

from tokiwa.config import get_settings

app = typer.Typer(help="Data retention: preview / run the purge, show capacity, reclaim SQLite space")


async def _with_db(fn: Any) -> Any:
    from tokiwa.db.session import create_all, dispose_engine, init_engine

    init_engine()
    try:
        await create_all()
        return await fn()
    finally:
        await dispose_engine()


def _human(n: int | None) -> str:
    if n is None:
        return "?"
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return str(n)


@app.command("run")
def run_cmd(
    dry_run: bool = typer.Option(False, "--dry-run", help="Only count what would be removed; change nothing"),
    pressure: bool | None = typer.Option(
        None,
        "--pressure/--no-pressure",
        help="Use (or not use) the shortened pressure_* retention regardless of the measured free space",
    ),
    as_json: bool = typer.Option(False, "--json", help="JSON output"),
) -> None:
    """Purge data older than the retention settings (open incidents, live actions and trips are protected)."""
    from tokiwa.retention.purge import run_purge

    cfg = get_settings().retention
    if not cfg.enabled and not dry_run:
        typer.echo("retention.enabled is false: nothing to do (use --dry-run to preview anyway)", err=True)
        raise typer.Exit(1)
    report = asyncio.run(
        _with_db(lambda: run_purge(dry_run=dry_run, force_pressure=pressure, time_limit=None))
    )
    if as_json:
        typer.echo(json.dumps(report.as_dict(), ensure_ascii=False, indent=2))
        return
    verb = "would remove (dry run)" if dry_run else "removed"
    typer.echo(f"{verb}{' [pressure retention]' if report.pressure else ''}:")
    for s in report.steps:
        what = "blank bodies of" if s.action == "scrub" else "delete"
        typer.echo(
            f"  {s.name:<18} {what} {s.would} rows older than {s.days} d"
            + (f"  (+{s.protected} kept: protected)" if s.protected else "")
        )
    if not report.steps:
        typer.echo("  (every retention setting is 0 = keep)")
    typer.echo(f"protected by open work: {report.protected}")
    if report.reclaim:
        typer.echo(report.reclaim)
    if dry_run:
        typer.echo("nothing was changed; run without --dry-run to apply.")


@app.command("status")
def status_cmd(as_json: bool = typer.Option(False, "--json", help="JSON output")) -> None:
    """Show the effective retention, the measured capacity and the last purge run."""
    from tokiwa.retention import capacity
    from tokiwa.retention.purge import load_state

    async def go() -> dict[str, Any]:
        return {
            "capacity": (await capacity.refresh_full()).as_dict(),
            "last_run": (await load_state()).get("last_run"),
        }

    cfg = get_settings().retention
    data = asyncio.run(_with_db(go))
    data["settings"] = cfg.model_dump(mode="json")
    if as_json:
        typer.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    cap = data["capacity"]
    typer.echo(f"retention enabled: {cfg.enabled}")
    typer.echo(
        f"free space: {cap['free_percent']}% (source: {cap['source']}), database {_human(cap['db_bytes'])}, "
        f"reusable inside the file {_human(cap['reusable_bytes'])}"
    )
    typer.echo(f"pressure: {cap['pressure']}, degraded storage: {cap['degraded']}")
    last = data["last_run"]
    if last:
        typer.echo(
            f"last run: {last['finished_at']}: "
            + ", ".join(f"{s['name']}={s['rows']}" for s in last["steps"])
        )
    else:
        typer.echo("last run: never")


@app.command("vacuum")
def vacuum_cmd(
    yes: bool = typer.Option(False, "--yes", help="Actually run VACUUM (default: only check and explain)"),
) -> None:
    """SQLite only: rewrite the database file to give deleted space back to the OS (and switch it to incremental vacuum).

    Needs about the database's size in free disk space and locks writers for the duration: ingest answers 503 with
    Retry-After meanwhile (shippers keep their events), but stop the server if you can. PostgreSQL: use VACUUM FULL /
    pg_repack on the server instead (docs/deploy.md section 13).
    """
    from tokiwa.retention import capacity

    path = capacity.sqlite_file()
    if path is None or not path.is_file():
        typer.echo(
            "not a SQLite file database (nothing to do here; see docs/deploy.md section 13 for PostgreSQL)",
            err=True,
        )
        raise typer.Exit(1)
    size = capacity.db_file_bytes(path)
    free = shutil.disk_usage(path.parent).free
    typer.echo(f"database {_human(size)}, free on its volume {_human(free)}")
    if free < size * 1.1:
        typer.echo(
            "not enough free space for VACUUM (needs about the size of the database): free some space first",
            err=True,
        )
        raise typer.Exit(1)
    if not yes:
        typer.echo("dry run: add --yes to VACUUM (writers are blocked while it runs)")
        return
    conn = sqlite3.connect(str(path), timeout=30)
    try:
        conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
        conn.execute("VACUUM")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()
    typer.echo(f"done: {_human(size)} -> {_human(capacity.db_file_bytes(path))}")
