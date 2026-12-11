"""``tokiwa backup create | verify | restore`` (audit #204)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import stat
from pathlib import Path

import pytest
from click.testing import Result
from typer.testing import CliRunner

from tokiwa import cli
from tokiwa.auth.files import create_private_file
from tokiwa.config import Settings, reset_settings_cache

SECRET_VALUE = "JWT-SECRET-VALUE-MUST-NEVER-BE-PRINTED-0123456789"
DECEPTION_VALUE = "ab" * 32


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _run(*args: str) -> Result:
    return CliRunner().invoke(cli.app, ["backup", *args])


@pytest.fixture
def install(settings: Settings) -> Settings:
    """An installed system: a SQLite database with one admin plus secret.key and deception.key."""
    asyncio.run(cli._create_user("admin", "correct-horse-battery", "admin"))
    data = Path(settings.server.data_dir)
    create_private_file(data / "secret.key", SECRET_VALUE + "\n")
    create_private_file(data / "deception.key", DECEPTION_VALUE + "\n")
    return settings


def _db_file(settings: Settings) -> Path:
    return Path(settings.database.url.removeprefix("sqlite+aiosqlite:///"))


def _users(path: Path) -> int:
    conn = sqlite3.connect(path)
    try:
        return int(conn.execute("SELECT count(*) FROM users").fetchone()[0])
    finally:
        conn.close()


def _make_backup(tmp_path: Path) -> Path:
    result = _run("create", "--out", str(tmp_path / "backups"))
    assert result.exit_code == 0, result.output
    (dest,) = (tmp_path / "backups").iterdir()
    return dest


def test_create_writes_db_keys_and_manifest_with_private_modes(install: Settings, tmp_path: Path) -> None:
    result = _run("create", "--out", str(tmp_path / "backups"))
    assert result.exit_code == 0, result.output
    (dest,) = (tmp_path / "backups").iterdir()
    assert dest.name.startswith("tokiwa-backup-")
    assert _mode(dest) == 0o700
    assert _mode(tmp_path / "backups") == 0o700
    names = {p.name for p in dest.iterdir()}
    assert names == {"tokiwa.db", "secret.key", "deception.key", "manifest.json"}  # no gate key yet
    assert all(_mode(p) == 0o600 for p in dest.iterdir())

    manifest = json.loads((dest / "manifest.json").read_text())
    assert manifest["format"] == 1 and manifest["contains_secrets"] is True
    assert manifest["database"]["included"] is True and manifest["database"]["users"] == 1
    assert manifest["database"]["integrity_check"] == "ok" and manifest["database"]["schema_revision"]
    assert set(manifest["files"]) == {"tokiwa.db", "secret.key", "deception.key"}
    assert (dest / "secret.key").read_text().strip() == SECRET_VALUE
    assert _users(dest / "tokiwa.db") == 1
    assert not list(dest.glob("*-wal")) and not list(dest.glob("*-shm"))

    # Secrets are never echoed; the warning is.
    assert SECRET_VALUE not in result.output and DECEPTION_VALUE not in result.output
    assert "SECRETS IN PLAINTEXT" in result.output
    assert SECRET_VALUE not in json.dumps(manifest)


def test_backup_includes_rows_that_only_live_in_the_wal(install: Settings, tmp_path: Path) -> None:
    """Why the online backup API and not a file copy: committed data may exist only in the -wal file."""
    db = _db_file(install)
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE only_in_wal (x TEXT)")
    conn.execute("INSERT INTO only_in_wal VALUES ('committed')")
    conn.commit()
    try:
        assert Path(f"{db}-wal").stat().st_size > 0
        dest = _make_backup(tmp_path)
    finally:
        conn.close()
    copy = sqlite3.connect(dest / "tokiwa.db")
    try:
        assert copy.execute("SELECT x FROM only_in_wal").fetchone() == ("committed",)
    finally:
        copy.close()


def test_create_refuses_an_empty_database_and_leaves_nothing_behind(
    settings: Settings, tmp_path: Path
) -> None:
    db = _db_file(settings)
    db.parent.mkdir(parents=True, exist_ok=True)
    sqlite3.connect(db).close()  # exists, but no tables / users
    result = _run("create", "--out", str(tmp_path / "backups"))
    assert result.exit_code == 1
    assert "no users" in result.output
    assert list((tmp_path / "backups").iterdir()) == []


def test_create_reports_a_missing_database_file(settings: Settings, tmp_path: Path) -> None:
    result = _run("create", "--out", str(tmp_path / "backups"))
    assert result.exit_code == 1 and "does not exist" in result.output
    assert not _db_file(settings).exists()  # looking must not create an empty database


def test_missing_key_files_are_noted_not_fatal(install: Settings, tmp_path: Path) -> None:
    (Path(install.server.data_dir) / "deception.key").unlink()
    result = _run("create", "--out", str(tmp_path / "backups"))
    assert result.exit_code == 0, result.output
    assert "deception.key not found" in result.output
    manifest = json.loads(next((tmp_path / "backups").iterdir()).joinpath("manifest.json").read_text())
    assert "deception.key" not in manifest["files"]


def test_verify_accepts_a_good_backup_and_rejects_a_modified_one(install: Settings, tmp_path: Path) -> None:
    dest = _make_backup(tmp_path)
    ok = _run("verify", str(dest))
    assert ok.exit_code == 0, ok.output
    assert "integrity ok" in ok.output and SECRET_VALUE not in ok.output

    (dest / "secret.key").write_text("tampered\n")
    bad = _run("verify", str(dest))
    assert bad.exit_code == 1 and "secret.key does not match the manifest" in bad.output


def test_verify_rejects_a_corrupt_database_and_foreign_file_names(install: Settings, tmp_path: Path) -> None:
    dest = _make_backup(tmp_path)
    manifest_path = dest / "manifest.json"
    manifest = json.loads(manifest_path.read_text())

    manifest["files"]["../../etc/passwd"] = {"sha256": "0" * 64, "size": 0}
    manifest_path.write_text(json.dumps(manifest))
    result = _run("verify", str(dest))
    assert result.exit_code == 1 and "unexpected file" in result.output

    del manifest["files"]["../../etc/passwd"]
    raw = (dest / "tokiwa.db").read_bytes()
    (dest / "tokiwa.db").write_bytes(raw[:4096] + b"\x00" * (len(raw) - 4096))  # same size, damaged content
    manifest_path.write_text(json.dumps(manifest))
    result = _run("verify", str(dest))
    assert result.exit_code == 1  # hash mismatch (and integrity would fail too)


def test_restore_after_losing_the_database_restores_everything(install: Settings, tmp_path: Path) -> None:
    dest = _make_backup(tmp_path)
    data = Path(install.server.data_dir)
    db = _db_file(install)
    (data / "installed").write_text("marker\n")  # the #160 guard would refuse an empty DB now
    db.unlink()
    for side in (Path(f"{db}-wal"), Path(f"{db}-shm")):
        side.unlink(missing_ok=True)
    (data / "secret.key").unlink()
    (dest / "secret.key").chmod(0o644)  # a backup that went through a copy with looser modes

    result = _run("restore", str(dest))
    assert result.exit_code == 0, result.output
    assert _users(db) == 1 and _mode(db) == 0o600
    assert (data / "secret.key").read_text().strip() == SECRET_VALUE
    assert _mode(data / "secret.key") == 0o600
    assert _mode(data / "deception.key") == 0o600
    assert "deception.key: already identical" in result.output
    assert SECRET_VALUE not in result.output


def test_restore_refuses_to_overwrite_data_without_force(install: Settings, tmp_path: Path) -> None:
    dest = _make_backup(tmp_path)
    db = _db_file(install)
    before = db.read_bytes()
    (Path(install.server.data_dir) / "secret.key").write_text("a-newer-secret-key\n")

    result = _run("restore", str(dest))
    assert result.exit_code == 2
    assert "not empty" in result.output and "--force" in result.output
    assert db.read_bytes() == before
    assert (
        Path(install.server.data_dir) / "secret.key"
    ).read_text() == "a-newer-secret-key\n"  # untouched too


def test_restore_force_keeps_the_previous_files_aside(install: Settings, tmp_path: Path) -> None:
    dest = _make_backup(tmp_path)
    data = Path(install.server.data_dir)
    db = _db_file(install)
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE added_after_backup (x)")
    conn.commit()
    conn.close()
    (data / "secret.key").write_text("a-newer-secret-key\n")

    result = _run("restore", str(dest), "--force")
    assert result.exit_code == 0, result.output
    conn = sqlite3.connect(db)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert "added_after_backup" not in tables  # the backup's database is in place
    (aside_db,) = db.parent.glob("tokiwa.db.before-restore-*")
    aside_tables = {r[0] for r in sqlite3.connect(aside_db).execute("SELECT name FROM sqlite_master")}
    assert "added_after_backup" in aside_tables
    (aside_key,) = data.glob("secret.key.before-restore-*")
    assert aside_key.read_text() == "a-newer-secret-key\n" and _mode(aside_key) == 0o600
    assert (data / "secret.key").read_text().strip() == SECRET_VALUE


def test_restore_refuses_when_the_server_seems_to_be_running(install: Settings, tmp_path: Path) -> None:
    dest = _make_backup(tmp_path)
    db = _db_file(install)
    db.unlink()
    Path(f"{db}-shm").write_bytes(b"\x00" * 32)  # what an open connection leaves next to the database
    result = _run("restore", str(dest))
    assert result.exit_code == 2 and "stop it first" in result.output
    assert not db.exists()


def test_restore_checks_the_backup_before_touching_anything(install: Settings, tmp_path: Path) -> None:
    dest = _make_backup(tmp_path)
    db = _db_file(install)
    (dest / "tokiwa.db").write_bytes(b"not a database")
    before = db.read_bytes()
    result = _run("restore", str(dest), "--force")
    assert result.exit_code == 1 and "does not match the manifest" in result.output
    assert db.read_bytes() == before
    assert list(db.parent.glob("*.before-restore-*")) == []


def test_postgresql_is_refused_unless_keys_only(
    install: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    full = _make_backup(tmp_path)  # made while the config still points at SQLite
    monkeypatch.setenv("TOKIWA_DATABASE__URL", "postgresql+asyncpg://tokiwa_app:pw@localhost/tokiwa")
    reset_settings_cache()

    refused = _run("create", "--out", str(tmp_path / "pg"))
    assert refused.exit_code == 2 and "pg_dump" in refused.output
    assert not (tmp_path / "pg").exists()

    keys = _run("create", "--out", str(tmp_path / "pg"), "--keys-only")
    assert keys.exit_code == 0, keys.output
    (kdir,) = (tmp_path / "pg").iterdir()
    manifest = json.loads((kdir / "manifest.json").read_text())
    assert manifest["database"]["included"] is False
    assert set(manifest["files"]) == {"secret.key", "deception.key"}
    assert not (kdir / "tokiwa.db").exists()
    assert "NOT included" in keys.output

    # A SQLite backup is not restored into a PostgreSQL configuration; the keys can be.
    (Path(install.server.data_dir) / "secret.key").unlink()
    no_db = _run("restore", str(full))
    assert no_db.exit_code == 2 and "pg_restore" in no_db.output
    assert not (Path(install.server.data_dir) / "secret.key").exists()
    only_keys = _run("restore", str(full), "--keys-only")
    assert only_keys.exit_code == 0, only_keys.output
    assert (Path(install.server.data_dir) / "secret.key").read_text().strip() == SECRET_VALUE

    # A keys-only backup restores the keys and says the database is a pg_restore job.
    (Path(install.server.data_dir) / "deception.key").unlink()
    result = _run("restore", str(kdir))
    assert result.exit_code == 0 and "pg_restore" in result.output
    assert (Path(install.server.data_dir) / "deception.key").is_file()


def test_the_backup_subcommand_is_registered() -> None:
    result = CliRunner().invoke(cli.app, ["backup", "--help"])
    assert result.exit_code == 0
    for word in ("create", "verify", "restore"):
        assert word in result.output


def test_llm_key_is_backed_up_and_restored_when_present(install: Settings, tmp_path: Path) -> None:
    """llm.key (decision 2026-12-09) encrypts the LLM API keys stored from the UI: it belongs with the database."""
    data = Path(install.server.data_dir)
    llm_value = "12" * 32
    create_private_file(data / "llm.key", llm_value + "\n")
    dest = _make_backup(tmp_path)
    manifest = json.loads((dest / "manifest.json").read_text())
    assert "llm.key" in manifest["files"] and _mode(dest / "llm.key") == 0o600
    (data / "llm.key").unlink()
    result = _run("restore", "--force", "--keys-only", str(dest))
    assert result.exit_code == 0, result.output
    assert (data / "llm.key").read_text().strip() == llm_value and _mode(data / "llm.key") == 0o600
    assert llm_value not in result.output


def test_audit_subject_key_is_backed_up_and_restored_when_present(install: Settings, tmp_path: Path) -> None:
    """audit-subject.key (#236) makes the subject hashes of the audit log matchable: it belongs with the database."""
    data = Path(install.server.data_dir)
    value = "34" * 32
    create_private_file(data / "audit-subject.key", value + "\n")
    dest = _make_backup(tmp_path)
    manifest = json.loads((dest / "manifest.json").read_text())
    assert "audit-subject.key" in manifest["files"] and _mode(dest / "audit-subject.key") == 0o600
    (data / "audit-subject.key").unlink()
    result = _run("restore", "--force", "--keys-only", str(dest))
    assert result.exit_code == 0, result.output
    assert (data / "audit-subject.key").read_text().strip() == value
    assert _mode(data / "audit-subject.key") == 0o600 and value not in result.output


def test_missing_audit_subject_key_is_only_a_note(install: Settings, tmp_path: Path) -> None:
    dest = _make_backup(tmp_path)
    manifest = json.loads((dest / "manifest.json").read_text())
    assert "audit-subject.key" not in manifest["files"]


def test_ml_dsa_policy_key_is_backed_up_and_restored_when_present(install: Settings, tmp_path: Path) -> None:
    """Issue #244: losing the ML-DSA-65 key makes every Gate with an mldsa65 pin refuse the server, like the Ed25519 one."""
    from tokiwa.policy_signing import MLDSA_KEY_FILE_NAME, load_mldsa_signing_key, mldsa_pin_text

    data = Path(install.server.data_dir)
    key = load_mldsa_signing_key(data, create=True)
    assert key is not None
    pin = mldsa_pin_text(key.public_key())
    pem = (data / MLDSA_KEY_FILE_NAME).read_bytes()
    dest = _make_backup(tmp_path)
    manifest = json.loads((dest / "manifest.json").read_text())
    assert MLDSA_KEY_FILE_NAME in manifest["files"] and _mode(dest / MLDSA_KEY_FILE_NAME) == 0o600
    (data / MLDSA_KEY_FILE_NAME).unlink()
    result = _run("restore", "--force", "--keys-only", str(dest))
    assert result.exit_code == 0, result.output
    assert (data / MLDSA_KEY_FILE_NAME).read_bytes() == pem and _mode(data / MLDSA_KEY_FILE_NAME) == 0o600
    restored = load_mldsa_signing_key(data)
    assert restored is not None and mldsa_pin_text(restored.public_key()) == pin
    assert b"PRIVATE KEY" not in result.output.encode()
