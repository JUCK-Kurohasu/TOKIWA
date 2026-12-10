"""``tokiwa backup`` - consistent backup and restore of a SQLite install (audit #204).

tokiwa backup create --out DIR     DB (SQLite online backup API) + key files + manifest, in DIR/tokiwa-backup-<UTC time>
tokiwa backup verify BACKUP_DIR    check a backup: manifest hashes, PRAGMA integrity_check, users > 0 (changes nothing)
tokiwa backup restore BACKUP_DIR   put a backup back (STOP THE SERVER first; refuses to overwrite data without --force)

**A backup made here contains secrets in plaintext**: ``secret.key`` (JWT signing key), ``deception.key`` (the key
ring behind every decoy credential and canary), ``gate-policy-signing.key`` (and its ML-DSA-65 sibling) when it exists, and a database with
password hashes and API-token hashes. Files are written 0600 in a 0700 directory and the commands say so loudly, but
TOKIWA does not encrypt: encrypt the directory (age, gpg, an encrypted volume) before it leaves this host. Secret
values are never printed or logged; the manifest holds only SHA-256 hashes and sizes.

What is in a backup (the layout the manual procedure of docs/deploy.md section 7 uses, in one command):

==========================  ====================================================================================
``tokiwa.db``               SQLite online-backup copy (consistent while the server runs), written as one file
                            (journal mode DELETE: no ``-wal`` / ``-shm`` to forget)
``secret.key``              JWT signing key (lose it and every login session ends; API tokens are unaffected)
``deception.key``           deception key ring (lose it and decoy values already in an attacker's hands are no
                            longer recognised - silently)
``gate-policy-signing.key`` Gate policy signing key (only exists after the first policy distribution), and its
                            ML-DSA-65 sibling ``gate-policy-signing-mldsa65.key`` once ``tokiwa gate policy-key
                            --mldsa`` created it (hybrid signature, issue #244)
``llm.key``                 key of the LLM API keys saved from the UI (only once one was saved)
``audit-subject.key``       HMAC key behind the subject hashes in the audit log of ``tokiwa data purge|export``
                            (only after the first purge / export; lose it and ``tokiwa data audit-lookup`` can no
                            longer say whether an address was purged - the audit entries themselves stay)
``manifest.json``           created_at, TOKIWA version, schema revision, user count, sha256 + size of each file
==========================  ====================================================================================

PostgreSQL: the database is **not** backed up here (use ``pg_dump``, docs/deploy.md section 7). ``backup create``
refuses unless ``--keys-only`` is given, so nobody mistakes a keys-only directory for a full backup (the manifest says
``database.included: false``); ``backup restore`` likewise restores keys only, and refuses a SQLite backup when the
configured database is PostgreSQL. The manifest proves integrity against accidents (truncated copy, bit rot), not
authenticity: whoever can edit the directory can edit the manifest too.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

import typer

from tokiwa import __version__
from tokiwa.config import get_settings
from tokiwa.util import utcnow

app = typer.Typer(
    help="Back up / restore the SQLite database and key files (backups contain SECRETS in plaintext)",
    no_args_is_help=True,
)

MANIFEST_NAME = "manifest.json"
MANIFEST_FORMAT = 1
DB_NAME = "tokiwa.db"
KEY_NAMES = (
    "secret.key",
    "deception.key",
    "gate-policy-signing.key",
    "gate-policy-signing-mldsa65.key",
    "llm.key",
    "audit-subject.key",
)
# Only these names are ever read from / written to by restore, whatever a (possibly edited) manifest says.
_ALLOWED = frozenset({DB_NAME, *KEY_NAMES})
EXIT_ERROR = 1
EXIT_REFUSED = 2

SECRETS_WARNING = (
    "!! THIS BACKUP CONTAINS SECRETS IN PLAINTEXT: the JWT signing key (secret.key), the deception key ring "
    "(deception.key), the Gate policy signing keys when present, the key of the LLM API keys stored from the UI "
    "(llm.key) when present, the key behind the subject hashes in the audit log (audit-subject.key) when present, "
    "and a database with password hashes, API-token hashes and those encrypted LLM API "
    "keys. Anyone who can read these files can forge logins, recognise your decoys and use your LLM account. TOKIWA does not encrypt "
    "backups: encrypt the directory (age / gpg / an encrypted volume) before it leaves this host and keep it "
    "readable by administrators only."
)


class _CliError(Exception):
    """A one-line, user-facing failure (exit 1)."""

    def __init__(self, message: str, code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class DbCheck:
    integrity: str
    users: int
    revision: str | None


# -- helpers -------------------------------------------------------------------------------------------------


def _sqlite_path(url: str) -> Path | None:
    """The database file of a SQLite URL; None for other databases. Refuses forms that are not a plain file."""
    for prefix in ("sqlite+aiosqlite:///", "sqlite:///"):
        if url.startswith(prefix):
            raw = url[len(prefix) :]
            if not raw or raw == ":memory:" or raw.startswith("file:") or "?" in raw:
                raise _CliError(
                    "the database URL is not a plain SQLite file path (in-memory, file: URI or query options): "
                    "back it up with its own tools"
                )
            return Path(raw)
    return None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_private(path: Path, data: bytes) -> None:
    """Create ``path`` (must not exist) with mode 0600 from the first byte (no umask window)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _copy_private(src: Path, dst: Path) -> None:
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with src.open("rb") as r, os.fdopen(fd, "wb") as w:
        shutil.copyfileobj(r, w)
        w.flush()
        os.fsync(w.fileno())


def _private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)


def _check_db(path: Path) -> DbCheck:
    """``PRAGMA integrity_check``, number of users (0 when there is no users table) and the Alembic revision."""
    if not path.is_file():
        raise _CliError(f"{path} does not exist")
    try:
        conn = sqlite3.connect(path, timeout=30)
    except sqlite3.Error as exc:
        raise _CliError(f"cannot open {path}: {exc}") from None
    try:
        try:
            rows = conn.execute("PRAGMA integrity_check").fetchall()
        except sqlite3.DatabaseError as exc:  # "file is not a database" and similar
            return DbCheck(f"unreadable: {exc}", 0, None)
        integrity = "ok" if rows == [("ok",)] else "; ".join(str(r[0]) for r in rows[:5])
        users = 0
        revision: str | None = None
        with contextlib.suppress(sqlite3.Error):
            users = int(conn.execute("SELECT count(*) FROM users").fetchone()[0])
        with contextlib.suppress(sqlite3.Error):
            row = conn.execute("SELECT version_num FROM alembic_version").fetchone()
            revision = str(row[0]) if row else None
        return DbCheck(integrity, users, revision)
    finally:
        conn.close()


def _db_state(path: Path) -> tuple[bool, DbCheck | None]:
    """(has content, check) of an existing target database; (False, None) when missing or zero bytes."""
    if not path.is_file() or path.stat().st_size == 0:
        return False, None
    return True, _check_db(path)


def _echo_secrets_warning() -> None:
    typer.secho(SECRETS_WARNING, err=True, fg=typer.colors.RED, bold=True)


def _fail(message: str, code: int = EXIT_ERROR) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code)


def _stamp(now: datetime) -> str:
    return now.strftime("%Y%m%dT%H%M%SZ")


def _settings_paths() -> tuple[Path, str, Path | None]:
    """(data_dir, database url, sqlite file or None). Raises _CliError for a SQLite form we cannot back up."""
    s = get_settings()
    return Path(s.server.data_dir), s.database.url, _sqlite_path(s.database.url)


# -- create --------------------------------------------------------------------------------------------------


def create_backup(out: Path, *, keys_only: bool = False) -> tuple[Path, dict[str, Any], list[str]]:
    """Write a backup under ``out``; returns (directory, manifest, warnings). Raises _CliError (nothing is left behind)."""
    data_dir, _url, db_path = _settings_paths()
    if db_path is None and not keys_only:
        raise _CliError(
            "the configured database is not SQLite: this command does not back it up (use pg_dump, see "
            "docs/deploy.md section 7). To back up only the key files in data_dir, add --keys-only",
            EXIT_REFUSED,
        )
    if db_path is not None and not keys_only and not db_path.is_file():
        raise _CliError(
            f"database file {db_path.resolve()} does not exist (wrong working directory or TOKIWA_DATABASE__URL? "
            "the default path ./data/tokiwa.db is relative)"
        )
    now = utcnow()
    _private_dir(out)
    dest = out / f"tokiwa-backup-{_stamp(now)}"
    try:
        dest.mkdir(mode=0o700)
    except FileExistsError:
        raise _CliError(f"{dest} already exists (a backup in the same second?); try again") from None
    os.chmod(dest, 0o700)  # the umask may have narrowed the mode argument, never widened it; be explicit
    warnings: list[str] = []
    files: dict[str, dict[str, Any]] = {}
    check: DbCheck | None = None
    try:
        if not keys_only:
            assert db_path is not None
            target = dest / DB_NAME
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            try:
                src = sqlite3.connect(db_path, timeout=30)
                try:
                    dst = sqlite3.connect(target)
                    try:
                        src.backup(dst)  # consistent snapshot while the server keeps writing
                        dst.execute("PRAGMA journal_mode=DELETE")  # one self-contained file, no -wal / -shm
                    finally:
                        dst.close()
                finally:
                    src.close()
            except sqlite3.Error as exc:
                raise _CliError(f"SQLite backup of {db_path} failed: {exc}") from None
            check = _check_db(target)
            if check.integrity != "ok":
                raise _CliError(f"the backup copy fails PRAGMA integrity_check: {check.integrity}")
            if check.users < 1:
                raise _CliError(
                    "the backup copy has no users: this database is empty (wrong database?), a backup of it "
                    "would not restore a working system"
                )
            files[DB_NAME] = {"sha256": _sha256(target), "size": target.stat().st_size, "secret": True}
        for name in KEY_NAMES:
            src_key = data_dir / name
            if not src_key.is_file():
                warnings.append(_missing_key_note(name))
                continue
            _copy_private(src_key, dest / name)
            files[name] = {
                "sha256": _sha256(dest / name),
                "size": (dest / name).stat().st_size,
                "secret": True,
            }
        manifest: dict[str, Any] = {
            "format": MANIFEST_FORMAT,
            "created_at": now.isoformat(),
            "tokiwa_version": __version__,
            "contains_secrets": True,
            "database": {
                "kind": "sqlite" if db_path is not None else "postgresql_or_other",
                "included": not keys_only,
                "file": DB_NAME if not keys_only else None,
                "schema_revision": check.revision if check else None,
                "users": check.users if check else None,
                "integrity_check": check.integrity if check else None,
            },
            "files": files,
        }
        _write_private(dest / MANIFEST_NAME, (json.dumps(manifest, indent=2) + "\n").encode())
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)  # never leave a half-written "backup" that looks real
        raise
    return dest, manifest, warnings


def _missing_key_note(name: str) -> str:
    notes = {
        "secret.key": (
            "secret.key not found in data_dir: the JWT secret may come from TOKIWA_SERVER__SECRET_KEY (then store "
            "that value yourself) or the server has never started here"
        ),
        "deception.key": (
            "deception.key not found in data_dir: it is created when the deception module first runs; without it "
            "decoy values are re-derived from secret.key only if that key is unchanged"
        ),
        "gate-policy-signing.key": (
            "gate-policy-signing.key not found (normal until the first Gate policy distribution)"
        ),
        "gate-policy-signing-mldsa65.key": (
            "gate-policy-signing-mldsa65.key not found (normal unless the hybrid policy signature was turned on with "
            "`tokiwa gate policy-key --mldsa`)"
        ),
        "llm.key": (
            "llm.key not found (normal until an LLM API key is saved from the UI); without it such keys have to be "
            "entered again after a restore"
        ),
        "audit-subject.key": (
            "audit-subject.key not found (normal until the first `tokiwa data purge|export`); without it the "
            "hashed subjects in the audit log can no longer be matched by `tokiwa data audit-lookup` after a restore"
        ),
    }
    return notes[name]


@app.command("create")
def create_cmd(
    out: Annotated[
        Path,
        typer.Option(
            "--out", help="Directory to create the backup in (a tokiwa-backup-<UTC time> folder is added)."
        ),
    ],
    keys_only: Annotated[
        bool,
        typer.Option(
            "--keys-only",
            help="Back up only the key files (for PostgreSQL: the database itself needs pg_dump).",
        ),
    ] = False,
) -> None:
    """Back up the SQLite database (online backup API) and the key files. THE RESULT CONTAINS SECRETS."""
    from tokiwa.cli import _setup_logging

    _setup_logging()
    try:
        data_dir, _url, db_path = _settings_paths()
        dest, manifest, warnings = create_backup(out, keys_only=keys_only)
    except _CliError as exc:
        raise _fail(str(exc), exc.code) from None
    typer.echo(f"backup written to {dest.resolve()} (directory 700, files 600)")
    typer.echo(f"data_dir: {data_dir.resolve()}")
    if db_path is not None:
        typer.echo(f"database: {db_path.resolve()}")
    else:
        typer.echo("database: NOT included (not SQLite): back it up with pg_dump (docs/deploy.md section 7)")
    db = manifest["database"]
    if db["included"]:
        typer.echo(
            f"checked: PRAGMA integrity_check = {db['integrity_check']}, users = {db['users']}, "
            f"schema revision = {db['schema_revision'] or '-'}"
        )
    for name, meta in manifest["files"].items():
        typer.echo(f"  {name}  {meta['size']} bytes  sha256 {meta['sha256'][:16]}...")
    for note in warnings:
        typer.echo(f"note: {note}", err=True)
    _echo_secrets_warning()


# -- verify --------------------------------------------------------------------------------------------------


def load_verified_manifest(backup: Path) -> dict[str, Any]:
    """Read ``manifest.json`` and check every listed file (allow-listed name, size, SHA-256) and the database."""
    mpath = backup / MANIFEST_NAME
    if not backup.is_dir() or not mpath.is_file():
        raise _CliError(f"{backup} is not a TOKIWA backup directory (no {MANIFEST_NAME})")
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        files = manifest["files"]
        db = manifest["database"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise _CliError(f"{mpath} is unreadable or malformed ({type(exc).__name__})") from None
    if manifest.get("format") != MANIFEST_FORMAT:
        raise _CliError(
            f"backup format {manifest.get('format')!r} is not supported by this TOKIWA (supports {MANIFEST_FORMAT})"
        )
    if not isinstance(files, dict) or not isinstance(db, dict):
        raise _CliError(f"{mpath} is malformed")
    for name, meta in files.items():
        if name not in _ALLOWED:
            raise _CliError(
                f"manifest lists an unexpected file {name!r}: refusing (not one of {sorted(_ALLOWED)})"
            )
        path = backup / name
        if not path.is_file():
            raise _CliError(f"{name} is listed in the manifest but missing from {backup}")
        if (
            not isinstance(meta, dict)
            or path.stat().st_size != meta.get("size")
            or _sha256(path) != meta.get("sha256")
        ):
            raise _CliError(
                f"{name} does not match the manifest (size / SHA-256): the backup is damaged or edited"
            )
    if db.get("included"):
        if DB_NAME not in files:
            raise _CliError(f"the manifest says the database is included but lists no {DB_NAME}")
        check = _check_db(backup / DB_NAME)
        if check.integrity != "ok":
            raise _CliError(f"{DB_NAME} fails PRAGMA integrity_check: {check.integrity}")
        if check.users < 1:
            raise _CliError(f"{DB_NAME} has no users: restoring it would not give a working system")
        db["_checked"] = {"users": check.users, "revision": check.revision}
    return manifest


@app.command("verify")
def verify_cmd(
    backup: Annotated[Path, typer.Argument(help="A tokiwa-backup-... directory.")],
) -> None:
    """Check a backup (manifest hashes, integrity_check, users > 0). Changes nothing."""
    try:
        manifest = load_verified_manifest(backup)
    except _CliError as exc:
        raise _fail(str(exc), exc.code) from None
    checked = manifest["database"].get("_checked")
    typer.echo(f"ok: {backup.resolve()}")
    typer.echo(f"created {manifest.get('created_at')} by TOKIWA {manifest.get('tokiwa_version')}")
    if checked:
        typer.echo(
            f"database: integrity ok, users {checked['users']}, schema revision {checked['revision'] or '-'}"
        )
    else:
        typer.echo("database: not included (keys only)")
    typer.echo("files: " + ", ".join(sorted(manifest["files"])))
    _echo_secrets_warning()


# -- restore -------------------------------------------------------------------------------------------------


def _set_aside(path: Path, stamp: str) -> Path | None:
    """Move an existing file to ``<name>.before-restore-<stamp>`` (mode 600); the data is never deleted."""
    if not path.exists() or (path.is_file() and path.stat().st_size == 0):
        return None
    aside = path.with_name(f"{path.name}.before-restore-{stamp}")
    os.replace(path, aside)
    with contextlib.suppress(OSError):
        os.chmod(aside, 0o600)
    return aside


def _install_file(src: Path, dst: Path) -> None:
    """Atomically put a copy of ``src`` at ``dst`` with mode 0600 (temp file in the same directory)."""
    tmp = dst.with_name(f".{dst.name}.restore.{os.getpid()}.tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    try:
        _copy_private(src, tmp)
        os.replace(tmp, dst)
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()


def restore_backup(backup: Path, *, force: bool = False, keys_only: bool = False) -> list[str]:
    """Restore ``backup`` into the configured data_dir / database. Returns report lines. Raises _CliError."""
    manifest = load_verified_manifest(backup)
    data_dir, _url, db_path = _settings_paths()
    files: dict[str, Any] = manifest["files"]
    db_in_backup = bool(manifest["database"].get("included"))
    do_db = db_in_backup and not keys_only
    if do_db and db_path is None:
        raise _CliError(
            "the backup holds a SQLite database but the configured database is not SQLite: restore it with the "
            "database's own tools (pg_restore), or restore only the key files with --keys-only",
            EXIT_REFUSED,
        )
    stamp = _stamp(utcnow())
    report: list[str] = []
    if do_db:
        assert db_path is not None
        has_content, state = _db_state(db_path)
        sidecars = [p for p in (Path(f"{db_path}-wal"), Path(f"{db_path}-shm")) if p.exists()]
        reasons: list[str] = []
        if has_content and state is not None:
            if state.integrity != "ok":
                reasons.append(f"{db_path} exists and is not a healthy SQLite database ({state.integrity})")
            elif state.users > 0:
                reasons.append(f"{db_path} is not empty (it has {state.users} user(s))")
        if sidecars:
            reasons.append(
                f"{', '.join(p.name for p in sidecars)} exist next to the database: the server is probably running "
                "(or crashed) - stop it first"
            )
        if reasons and not force:
            raise _CliError(
                "refusing to restore: " + "; ".join(reasons) + ". Stop the server and, if you really want to "
                "replace this data, run again with --force (the current files are kept as *.before-restore-*).",
                EXIT_REFUSED,
            )
        _private_dir(db_path.parent)
        tmp = db_path.with_name(f".{db_path.name}.restore.{os.getpid()}.tmp")
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        try:
            _copy_private(backup / DB_NAME, tmp)
            check = _check_db(tmp)
            if check.integrity != "ok" or check.users < 1:
                raise _CliError(
                    f"the copy to restore failed its check ({check.integrity}, users {check.users})"
                )
            for old in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
                aside = _set_aside(old, stamp)
                if aside is not None:
                    report.append(f"kept the previous {old.name} as {aside.name}")
            os.replace(tmp, db_path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                tmp.unlink()
        os.chmod(db_path, 0o600)
        final = _check_db(db_path)
        if final.integrity != "ok" or final.users < 1:
            raise _CliError(f"the restored database fails its check ({final.integrity}, users {final.users})")
        report.append(
            f"database restored to {db_path.resolve()}: integrity ok, users {final.users}, "
            f"schema revision {final.revision or '-'}"
        )
    elif db_in_backup:
        report.append("database not touched (--keys-only)")
    else:
        report.append("this backup has no database (keys only): restore the database with pg_restore")
    _private_dir(data_dir)
    for name in KEY_NAMES:
        if name not in files:
            continue
        dst = data_dir / name
        if dst.is_file() and _sha256(dst) == files[name]["sha256"]:
            report.append(f"{name}: already identical, left alone")
            continue
        aside = _set_aside(dst, stamp)
        if aside is not None:
            report.append(f"kept the previous {name} as {aside.name}")
        _install_file(backup / name, dst)
        os.chmod(dst, 0o600)
        report.append(f"{name}: restored (mode 600)")
    for name in KEY_NAMES:
        if name not in files and (data_dir / name).is_file():
            report.append(f"note: {name} is not in the backup; the existing one was left in place")
    return report


@app.command("restore")
def restore_cmd(
    backup: Annotated[Path, typer.Argument(help="A tokiwa-backup-... directory.")],
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            help="Replace a database that has users (or sidecar files). The old files are kept as *.before-restore-*.",
        ),
    ] = False,
    keys_only: Annotated[
        bool, typer.Option("--keys-only", help="Restore only the key files; leave the database alone.")
    ] = False,
) -> None:
    """Restore a backup into the configured data_dir / SQLite database. STOP THE SERVER FIRST."""
    from tokiwa.cli import _setup_logging

    _setup_logging()
    typer.echo(
        "Restoring while the server is running corrupts the database: stop it first "
        "(docker compose stop tokiwa / stop `tokiwa serve`).",
        err=True,
    )
    try:
        report = restore_backup(backup, force=force, keys_only=keys_only)
    except _CliError as exc:
        raise _fail(str(exc), exc.code) from None
    for line in report:
        typer.echo(line)
    typer.echo(
        "next: start the server. `tokiwa db status` shows whether the restored schema needs `tokiwa db upgrade` "
        "(an older backup does; back up again first)."
    )
    _echo_secrets_warning()
