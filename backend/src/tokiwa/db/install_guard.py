"""Refuse to start an installed TOKIWA on an empty database (audit #160).

Restoring a bare copy of a live SQLite file (the data sits in ``-wal``), a typo in the database URL or a different
working directory with the relative default path all used to start TOKIWA on a fresh, empty database: no users, so
``/auth/setup`` reopened and the server answered ``/health`` ok as if this were the first boot.

An install is marked by ``<data_dir>/installed`` (mode 600), written once the database has a user: by the first
setup, or at startup for an existing install that predates the marker. ``secret.key`` is not used as the marker: it
is created at first boot, before anyone has set up an account, so a crash in between would block the next start.
When the marker is present and the database has no users (or no users table), startup stops with an explanation.
``TOKIWA_ALLOW_EMPTY_DB=1`` overrides it for a deliberate reset (the marker is then rewritten by the next setup).
"""

from __future__ import annotations

import contextlib
import logging
import os
from pathlib import Path

from sqlalchemy import func, inspect, select
from sqlalchemy.ext.asyncio import AsyncEngine

from tokiwa.config import get_settings
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

ALLOW_EMPTY_DB_ENV = "TOKIWA_ALLOW_EMPTY_DB"
MARKER_NAME = "installed"


class EmptyDatabaseError(RuntimeError):
    """The data directory belongs to an installed TOKIWA but the database is empty."""


def marker_path() -> Path:
    return Path(get_settings().server.data_dir) / MARKER_NAME


async def user_count(engine: AsyncEngine) -> int | None:
    """Users in the database; None when the users table does not exist yet."""
    async with engine.connect() as conn:
        has_table = await conn.run_sync(lambda c: inspect(c).has_table("users"))
        if not has_table:
            return None
        from tokiwa.db.models.core import UserRow

        return int((await conn.execute(select(func.count()).select_from(UserRow))).scalar_one())


async def check_before_schema(engine: AsyncEngine) -> None:
    """Raise :class:`EmptyDatabaseError` when an installed system is about to start on an empty database."""
    marker = marker_path()
    if not marker.is_file():
        return
    users = await user_count(engine)
    if users:
        return
    if os.environ.get(ALLOW_EMPTY_DB_ENV, "").strip().lower() in {"1", "true", "yes", "on"}:
        log.warning(
            "database is empty although %s exists; starting anyway (%s is set)", marker, ALLOW_EMPTY_DB_ENV
        )
        return
    url = get_settings().database.url
    raise EmptyDatabaseError(
        f"{marker} says this data directory belongs to an installed TOKIWA, but the database "
        f"({_masked(url)}) has {'no users table' if users is None else 'no users'}. This usually means the "
        "wrong database: a restored copy of tokiwa.db without its -wal file, a misspelt TOKIWA_DATABASE__URL, or "
        "a different working directory for the relative default path. Starting would reopen /auth/setup to "
        f"anyone. Fix the database setting, or set {ALLOW_EMPTY_DB_ENV}=1 to start empty on purpose."
    )


async def mark_if_installed(engine: AsyncEngine) -> None:
    """Write the marker when the database has users (existing installs predating the marker). Never raises."""
    if marker_path().is_file():
        return
    try:
        users = await user_count(engine)
    except Exception:
        log.exception("could not count users for the install marker")
        return
    if users:
        write_marker()


def write_marker() -> None:
    """Create ``<data_dir>/installed`` (mode 600). Fails soft: a read-only data_dir only loses this guard."""
    path = marker_path()
    if path.is_file():
        return
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"TOKIWA install marker (audit #160). Created {utcnow().isoformat()}.\n")
    except FileExistsError:
        return
    except OSError as exc:
        log.warning("could not write the install marker %s (%s): the empty-database guard is off", path, exc)
        with contextlib.suppress(OSError):
            path.unlink()


def _masked(url: str) -> str:
    from tokiwa.config_diagnostics import display_value

    return str(display_value("url", url))
