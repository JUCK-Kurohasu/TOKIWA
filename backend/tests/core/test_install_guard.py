"""Audit #160: an installed TOKIWA refuses to start on an empty database instead of reopening /auth/setup."""

from __future__ import annotations

import os
import stat

import httpx
import pytest

from tokiwa.db import install_guard


async def _boot(settings) -> None:  # type: ignore[no-untyped-def]
    from tokiwa.api.app import create_app

    app = create_app(run_jobs=False)
    async with app.router.lifespan_context(app):
        pass


async def test_setup_writes_marker_and_empty_db_is_refused(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    settings,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    marker = install_guard.marker_path()
    assert marker.is_file()  # written by /auth/setup
    assert stat.S_IMODE(os.stat(marker).st_mode) == 0o600
    # The operator points TOKIWA at the wrong (empty) database file, e.g. a bare copy without -wal.
    from tokiwa.config import reset_settings_cache

    monkeypatch.setenv("TOKIWA_DATABASE__URL", f"sqlite+aiosqlite:///{tmp_path / 'restored-copy.db'}")
    reset_settings_cache()
    with pytest.raises(install_guard.EmptyDatabaseError, match="TOKIWA_ALLOW_EMPTY_DB"):
        await _boot(settings)
    monkeypatch.setenv("TOKIWA_ALLOW_EMPTY_DB", "1")
    await _boot(settings)  # deliberate reset: starts


@pytest.mark.usefixtures("db")  # a clean database also under TOKIWA_TEST_DATABASE_URL (shared PostgreSQL)
async def test_first_boot_and_existing_install_migration(settings) -> None:  # type: ignore[no-untyped-def]
    """A fresh data dir boots (no marker); an install that already has users gets the marker at startup."""
    await _boot(settings)
    assert not install_guard.marker_path().exists()  # nobody set up yet: still a first boot
    from tokiwa.cli import _create_user

    await _create_user("admin", "correct-horse-battery", "admin")
    await _boot(settings)
    assert install_guard.marker_path().is_file()


def test_unwritable_data_dir_fails_soft(settings, monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setattr(install_guard, "marker_path", lambda: blocker / "sub" / "installed")
    install_guard.write_marker()  # no exception
