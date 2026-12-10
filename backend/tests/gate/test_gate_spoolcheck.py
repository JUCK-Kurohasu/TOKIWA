"""Issue #245 (B, D): the start-up check of the disk spool and ``tokiwa gate spool status | purge``.

The spool holds already-redacted events as plaintext; these tests pin what the Gate reports about the directory
around it (owner / modes / free space / leftovers) and that ``purge`` is a dry run unless ``--yes`` and only ever
removes files that look like spool segments.

Permission-related cases that need a different owner or an unprivileged user cannot be produced as root or without
``chown`` rights: the owner is injected (``euid=``) instead, and the one test that needs the kernel to refuse a
read (``chmod 000``) is skipped when running as root, where the kernel would not refuse it.
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from gate_helpers import FakeServer, client_for
from gate_helpers import GateFactory as GateFactoryT
from typer.testing import CliRunner

from tokiwa import cli
from tokiwa.config import Settings, reset_settings_cache
from tokiwa.gate.spool import Spool
from tokiwa.gate.spoolcheck import (
    LOW_DISK_FLOOR_BYTES,
    check_spool,
    find_leftovers,
    purge,
    resolve_spool_dir,
    scan_dir,
)
from tokiwa.schemas.events import Endpoint, Event, EventKind, HttpInfo

MB = 1024 * 1024
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def _event(i: int, *, stamp: datetime | None = None) -> Event:
    kwargs: dict[str, object] = {"timestamp": stamp} if stamp else {}
    return Event(
        kind=EventKind.HTTP,
        dataset="gate.http",
        sensor_id="gate-test",
        source=Endpoint(ip="203.0.113.7"),
        http=HttpInfo(method="GET", path=f"/secret-looking/{i}", query="token=hunter2", status=200),
        **kwargs,  # type: ignore[arg-type]
    )


def _spool_with(directory: Path, n: int, *, stamp: datetime | None = None) -> Path:
    """A real spool directory (written through ``Spool`` so the format is the real one) holding ``n`` events."""
    sp = Spool(directory, 4 * MB)
    sp.open()
    sp.append([(False, _event(i, stamp=stamp)) for i in range(n)])
    return directory


def _plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


# ------------------------------------------------------------------------------------------ scanning
def test_scan_counts_segments_events_bytes_and_the_first_event_time(tmp_path: Path) -> None:
    stamp = datetime(2026, 12, 1, 3, 4, 5, tzinfo=UTC)
    d = _spool_with(tmp_path / "gate-spool-a", 7, stamp=stamp)
    info = scan_dir(d)
    assert info.exists and info.is_dir
    assert info.events == 7 and len(info.segments) == 1 and info.bytes > 0
    assert info.oldest_event == stamp and info.oldest_from == "event"
    assert info.mode == 0o700 and info.insecure_segments == 0


def test_scan_of_a_missing_directory_and_of_torn_or_foreign_files(tmp_path: Path) -> None:
    assert scan_dir(tmp_path / "nope").exists is False
    d = _spool_with(tmp_path / "gate-spool-a", 2)
    seg = next(d.glob("spool-*.jsonl"))
    with seg.open("ab") as f:
        f.write(b'P\t{"torn')  # a crash mid-write
    (d / "notes.txt").write_text("not a segment")
    info = scan_dir(d)
    assert info.events == 3  # lines, torn included (as Spool.open() counts)
    assert info.foreign_files == ["notes.txt"]


def test_scan_without_lines_does_not_read_the_segments(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-a", 5)
    info = scan_dir(d, with_lines=False)
    assert info.bytes > 0 and info.events == 0
    assert info.oldest_from == "mtime"


def test_resolve_spool_dir(tmp_path: Path) -> None:
    assert resolve_spool_dir("gate 1/x", None, tmp_path) == tmp_path / "gate-spool-gate_1_x"
    assert resolve_spool_dir("any", Path("/var/x"), tmp_path) == Path("/var/x")


def test_leftovers_skip_own_symlinks_and_plain_files(tmp_path: Path) -> None:
    own = _spool_with(tmp_path / "gate-spool-me", 1)
    _spool_with(tmp_path / "gate-spool-old", 4)
    (tmp_path / "gate-spool-file").write_text("x")  # a file, not a directory
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "gate-spool-link").symlink_to(elsewhere)
    (tmp_path / "unrelated").mkdir()
    # the same base listed twice (data_dir == own.parent is the usual case) must not double-count
    found = find_leftovers(own, [tmp_path, tmp_path])
    assert [d.path.name for d in found] == ["gate-spool-old"]
    assert found[0].bytes > 0


# ------------------------------------------------------------------------------------------ start-up check
def _codes(check: object) -> list[str]:
    return [f.code for f in check.findings]  # type: ignore[attr-defined]


def test_a_clean_spool_has_no_findings(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-me", 3)
    check = check_spool(d, 256 * MB, [tmp_path], free=10 * 1024 * MB)
    assert check.findings == []
    health = check.to_health()
    assert health["warnings"] == [] and health["dir_mode"] == "0700" and health["other_dirs"] == 0
    assert health["free_mb"] == 10 * 1024


def test_a_directory_group_and_other_can_enter_is_reported(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-me", 1)
    d.chmod(0o755)
    next(d.glob("spool-*.jsonl")).chmod(0o644)
    codes = _codes(check_spool(d, 256 * MB, [tmp_path], free=10 * 1024 * MB))
    assert codes == ["dir_perm_open", "file_perm_open"]


def test_a_foreign_owner_is_reported(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-me", 1)
    own_uid = os.stat(d).st_uid
    check = check_spool(d, 256 * MB, [tmp_path], euid=own_uid + 1, free=10 * 1024 * MB)
    assert _codes(check) == ["owner_mismatch"]
    assert f"uid {own_uid}" in check.findings[0].message


def test_low_free_space_is_reported_against_the_room_the_spool_may_still_use(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-me", 1)
    # free < cap
    assert _codes(check_spool(d, 256 * MB, [tmp_path], free=100 * MB)) == ["low_disk"]
    # free below the small floor even though the cap itself is tiny
    assert _codes(check_spool(d, 8 * MB, [tmp_path], free=LOW_DISK_FLOOR_BYTES - 1)) == ["low_disk"]
    # enough room for what is still to come (the cap minus what is already on disk)
    held = scan_dir(d).bytes
    assert _codes(check_spool(d, held + 70 * MB, [tmp_path], free=80 * MB)) == []


def test_free_space_of_a_directory_that_does_not_exist_yet_uses_its_parent(tmp_path: Path) -> None:
    check = check_spool(tmp_path / "new" / "gate-spool-x", 256 * MB, [tmp_path])
    assert check.own is not None and check.own.exists is False
    assert check.free is not None and check.free > 0
    assert not {"dir_perm_open", "owner_mismatch"} & set(_codes(check))


def test_leftover_spools_and_stale_segments_are_counted_never_shown(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-me", 2)
    old = _spool_with(tmp_path / "gate-spool-gate-old", 9)
    seg = next(d.glob("spool-*.jsonl"))
    week_ago = (datetime.now(UTC) - timedelta(days=9)).timestamp()
    os.utime(seg, (week_ago, week_ago))
    check = check_spool(d, 256 * MB, [tmp_path], free=10 * 1024 * MB)
    assert _codes(check) == ["stale_segments", "other_spools"]
    text = " ".join(f.message for f in check.findings)
    assert "gate-spool-gate-old" in text and "1 other spool" in text
    assert "hunter2" not in text and "secret-looking" not in text  # contents never leave the files
    assert check.to_health()["other_dirs"] == 1
    assert old.exists()  # looking is not touching


def test_leftovers_are_reported_even_when_the_spool_is_off(tmp_path: Path) -> None:
    _spool_with(tmp_path / "gate-spool-old", 1)
    check = check_spool(None, 0, [tmp_path])
    assert check.enabled is False and _codes(check) == ["other_spools"]


# ------------------------------------------------------------------------------------------ in the Gate
async def test_gate_logs_the_findings_and_shows_a_small_summary_in_health(
    make_gate: GateFactoryT,
    fake_server: FakeServer,
    settings: Settings,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    own = tmp_path / "data" / "gate-spool-gate-test"
    _spool_with(own, 2)
    own.chmod(0o750)
    _spool_with(settings.server.data_dir / "gate-spool-other", 3)
    app, gate = await make_gate()
    with caplog.at_level(logging.WARNING, logger="tokiwa.gate.spoolcheck"):
        await gate._check_spool()
    assert "dir_perm_open" in caplog.text and "other_spools" in caplog.text
    async with client_for(app, ip="127.0.0.1") as c:
        local = (await c.get("/__tokiwa/health")).json()
    async with client_for(app, ip="8.8.4.4") as c:
        public = (await c.get("/__tokiwa/health")).json()
    sc = local["spool_check"]
    assert sc["enabled"] is True and sc["other_dirs"] == 1 and "dir_perm_open" in sc["warnings"]
    assert "path" not in json.dumps(sc) and str(tmp_path) not in json.dumps(sc)
    assert "spool_check" not in public


async def test_a_failing_check_never_stops_the_gate(
    make_gate: GateFactoryT, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _app, gate = await make_gate()

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("nope")

    monkeypatch.setattr("tokiwa.gate.app.check_spool", boom)
    await gate._check_spool()
    assert gate.spool_check is None and "start-up check of the disk spool failed" in caplog.text


@pytest.mark.skipif(IS_ROOT, reason="root can read a 000 directory, so the kernel would not refuse it")
def test_an_unreadable_directory_is_reported_not_raised(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-me", 1)
    d.chmod(0o000)
    try:
        info = scan_dir(d)
        assert info.error == "PermissionError"
    finally:
        d.chmod(0o700)


# ------------------------------------------------------------------------------------------ purge
def test_purge_is_a_dry_run_unless_told_to_delete(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-old", 5)
    res = purge(scan_dir(d, with_lines=False), delete=False)
    assert len(res.files) == 1 and res.deleted == 0
    assert any(d.glob("spool-*.jsonl"))
    res = purge(scan_dir(d, with_lines=False), delete=True)
    assert res.deleted == 1 and res.removed_dir and not d.exists()


def test_purge_leaves_everything_that_is_not_a_segment(tmp_path: Path) -> None:
    d = _spool_with(tmp_path / "gate-spool-old", 2)
    keep = d / "my-notes.txt"
    keep.write_text("keep me")
    sub = d / "spool-0000000099.jsonl"  # named like a segment, but a directory
    sub.mkdir()
    res = purge(scan_dir(d, with_lines=False), delete=True)
    assert res.deleted == 1 and not res.removed_dir
    assert keep.read_text() == "keep me" and sub.is_dir()
    assert sorted(res.kept) == ["my-notes.txt", "spool-0000000099.jsonl"]


# ------------------------------------------------------------------------------------------ CLI
@pytest.fixture
def cli_env(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("TOKIWA_GATE__SENSOR_ID", "gate-me")
    reset_settings_cache()
    data = settings.server.data_dir
    data.mkdir(parents=True, exist_ok=True)
    return data


def _run(*args: str) -> tuple[int, str]:
    r = CliRunner().invoke(cli.app, ["gate", "spool", *args], env={"COLUMNS": "200"})
    return r.exit_code, _plain(r.output)


def test_status_shows_counts_but_no_contents(cli_env: Path) -> None:
    stamp = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
    _spool_with(cli_env / "gate-spool-gate-me", 4, stamp=stamp)
    _spool_with(cli_env / "gate-spool-gate-old", 6)
    code, out = _run("status")
    assert code == 0, out
    assert "gate-spool-gate-me" in out and "events pending 4" in out and "2026-11-30T12:00:00" in out
    assert "gate-spool-gate-old" in out and "events pending 6" in out
    assert "mode 0700" in out
    assert "hunter2" not in out and "secret-looking" not in out and "203.0.113.7" not in out


def test_status_json_and_a_spool_that_does_not_exist_yet(cli_env: Path) -> None:
    code, out = _run("status", "--json")
    assert code == 0
    doc = json.loads(out)
    assert doc["own"]["exists"] is False and doc["others"] == [] and doc["cap_bytes"] == 256 * MB
    _spool_with(cli_env / "gate-spool-gate-me", 3)
    doc = json.loads(_run("status", "--json")[1])
    assert doc["own"]["events"] == 3 and doc["own"]["segments"] == 1


def test_purge_without_yes_deletes_nothing_and_says_so(cli_env: Path) -> None:
    mine = _spool_with(cli_env / "gate-spool-gate-me", 2)
    old = _spool_with(cli_env / "gate-spool-gate-old", 2)
    code, out = _run("purge", "--scope", "all")
    assert code == 0
    assert "would delete" in out and "dry run" in out and "--yes" in out
    assert any(mine.glob("spool-*.jsonl")) and any(old.glob("spool-*.jsonl"))


def test_purge_default_scope_is_the_leftovers_not_the_spool_in_use(cli_env: Path) -> None:
    mine = _spool_with(cli_env / "gate-spool-gate-me", 2)
    old = _spool_with(cli_env / "gate-spool-gate-old", 2)
    code, out = _run("purge", "--yes")
    assert code == 0, out
    assert "deleted 1 segment file(s)" in out
    assert not old.exists()
    assert any(mine.glob("spool-*.jsonl"))


def test_purge_own_scope_with_yes_removes_this_sensors_spool(cli_env: Path) -> None:
    mine = _spool_with(cli_env / "gate-spool-gate-me", 2)
    old = _spool_with(cli_env / "gate-spool-gate-old", 2)
    code, out = _run("purge", "--scope", "own", "--yes")
    assert code == 0, out
    assert not mine.exists() and old.exists()


def test_purge_rejects_an_unknown_scope(cli_env: Path) -> None:
    code, out = _run("purge", "--scope", "everything", "--yes")
    assert code == 2 and "--scope" in out


def test_spool_commands_are_registered() -> None:
    r = CliRunner().invoke(cli.app, ["gate", "spool", "--help"], env={"COLUMNS": "200"})
    assert r.exit_code == 0
    out = _plain(r.output)
    assert "status" in out and "purge" in out
