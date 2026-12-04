"""Audit #193: events that do not fit in memory while the server is away go to disk and are sent oldest first."""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path

import httpx
import pytest
from gate_helpers import FakeServer

from tokiwa.config import GateSettings, Settings
from tokiwa.gate.app import _spool_dir
from tokiwa.gate.shipper import EventShipper
from tokiwa.gate.spool import Spool
from tokiwa.schemas.events import Endpoint, Event, EventKind, HttpInfo

MB = 1024 * 1024


def _event(i: int, *, notable: bool = False) -> Event:
    """A plain page view, or (notable) a request with a query string: not what is dropped first."""
    return Event(
        kind=EventKind.HTTP,
        dataset="gate.http",
        sensor_id="gate-test",
        source=Endpoint(ip="203.0.113.7"),
        http=HttpInfo(method="GET", path=f"/p/{i}", query="id=1" if notable else None, status=200),
        labels={"i": str(i)},
    )


def _shipper(
    server: FakeServer, spool: Path | None, *, max_mb: int = 4, **kw: object
) -> tuple[EventShipper, httpx.AsyncClient]:
    client = httpx.AsyncClient(transport=httpx.MockTransport(server.handler))
    args: dict[str, object] = {
        "batch_size": 5,
        "flush_interval": 0.05,
        "max_queue": 20,
        "sensor_id": "gate-x",
        "spool_dir": spool,
        "spool_max_bytes": max_mb * MB,
    }
    args.update(kw)
    return EventShipper(client, "http://tokiwa.test", "tkw_ship", **args), client  # type: ignore[arg-type]


def _ids(server: FakeServer) -> list[int]:
    return [int(e["labels"]["i"]) for e in server.events if e["dataset"] != "gate.health"]


def _health(server: FakeServer) -> list[dict[str, object]]:
    return [e for e in server.events if e["dataset"] == "gate.health"]


async def _loop_step(shipper: EventShipper) -> None:
    """What ``run()`` does before each flush decision, without the timing."""
    if shipper._in_memory() > shipper._spill_above:
        await shipper._spill(shipper._spill_to)


# ------------------------------------------------------------------------------------------ Spool alone
def test_spool_round_trip_modes_and_rotation(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "spool", max_bytes=4 * MB, segment_bytes=64 * 1024)
    spool.open()
    assert stat.S_IMODE(os.stat(spool.directory).st_mode) == 0o700
    spool.append([(i % 2 == 0, _event(i)) for i in range(600)])
    assert spool.events == 600 and len(spool.segments) > 1  # rotated
    for seg in spool.segments:
        assert stat.S_IMODE(os.stat(seg.path).st_mode) == 0o600
    got: list[int] = []
    while (peek := spool.peek(50)) is not None:
        got += [int(e.labels["i"]) for e in peek.events]
        spool.commit(peek)
    assert got == list(range(600))  # oldest first, none lost
    assert spool.events == 0 and spool.size == 0  # fully read segments are deleted
    assert not list(spool.directory.glob("spool-*.jsonl"))


def test_spool_skips_and_counts_torn_and_garbage_lines(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "s", max_bytes=4 * MB)
    spool.open()
    spool.append([(False, _event(i)) for i in range(3)])
    path = spool.segments[0].path
    with path.open("ab") as f:  # what a crash mid-write leaves, and some damage
        f.write(b"P\t{not json\n")
        f.write(b"X\tgarbage\n")
        f.write(b'N\t{"kind":"http","dataset":"gate.http"')  # torn: no closing brace, no newline
    again = Spool(tmp_path / "s", max_bytes=4 * MB)
    again.open()  # a restart
    assert again.events == 6
    peek = again.peek(100)
    assert peek is not None
    assert [int(e.labels["i"]) for e in peek.events] == [0, 1, 2]
    assert peek.corrupt == 3 and peek.lines == 6
    again.commit(peek)
    assert again.events == 0 and not list(again.directory.glob("spool-*.jsonl"))


def test_spool_never_appends_to_a_leftover_segment(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "s", max_bytes=4 * MB)
    spool.open()
    spool.append([(False, _event(1))])
    old = spool.segments[0].path
    old.write_bytes(old.read_bytes() + b'P\t{"torn"')  # no newline at the end
    again = Spool(tmp_path / "s", max_bytes=4 * MB)
    again.open()
    again.append([(False, _event(2))])
    assert len(again.segments) == 2 and again.segments[0].path == old  # a new segment, not the torn one
    got = []
    while (p := again.peek(10)) is not None:
        got += [int(e.labels["i"]) for e in p.events]
        again.commit(p)
    assert got == [1, 2]


def test_spool_cap_deletes_oldest_and_says_how_many(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "s", max_bytes=256 * 1024, segment_bytes=64 * 1024)
    spool.open()
    total_dropped = total_notable = 0
    for start in range(0, 2000, 200):
        out = spool.append([(i % 4 == 0, _event(i)) for i in range(start, start + 200)])
        total_dropped += out.dropped
        total_notable += out.dropped_notable
    assert spool.size <= 256 * 1024 + 64 * 1024
    assert total_dropped > 0 and 0 < total_notable < total_dropped
    assert spool.events + total_dropped == 2000
    first = spool.peek(1)
    assert first is not None and int(first.events[0].labels["i"]) >= total_dropped  # the oldest went first


def test_spool_open_refuses_a_directory_it_cannot_use(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(OSError):
        Spool(
            blocker / "spool", max_bytes=MB
        ).open()  # (root ignores permission bits: use a path that cannot exist)


# ------------------------------------------------------------------------------------------ with the shipper
async def test_flood_during_an_outage_is_kept_not_dropped(fake_server: FakeServer, tmp_path: Path) -> None:
    """Without the spool, 100 query-string requests against max_queue=20 lose the first 80 (the attack with them)."""
    shipper, client = _shipper(fake_server, tmp_path / "spool")
    async with client:
        await shipper.open_spool()
        fake_server.down = True
        for i in range(100):
            shipper.submit(_event(i, notable=True))
            await _loop_step(shipper)
        assert shipper.stats.dropped_overflow == 0
        assert shipper.stats.spooled > 0 and shipper._in_memory() <= shipper.max_queue
        assert len(shipper) == 100
        fake_server.down = False
        assert await shipper.flush() == 100
    assert _ids(fake_server) == list(range(100))  # all of them, oldest first
    assert _health(fake_server) == []  # nothing was lost, nothing to report
    assert shipper.stats.spooled == 0 and not list((tmp_path / "spool").glob("spool-*.jsonl"))


async def test_the_old_behaviour_without_a_spool(fake_server: FakeServer) -> None:
    shipper, client = _shipper(fake_server, None, spool_max_bytes=0)
    async with client:
        await shipper.open_spool()
        fake_server.down = True
        for i in range(100):
            shipper.submit(_event(i, notable=True))
            await _loop_step(shipper)
        assert shipper.stats.dropped_overflow == 80 and shipper.stats.dropped_notable == 80
        fake_server.down = False
        await shipper.flush()
    assert _ids(fake_server) == list(range(80, 100))


async def test_spool_cap_overflow_is_reported_like_any_other_drop(
    fake_server: FakeServer, tmp_path: Path
) -> None:
    shipper, client = _shipper(
        fake_server, tmp_path / "s", spool_max_bytes=256 * 1024, max_queue=400, batch_size=100
    )
    async with client:
        await shipper.open_spool()
        fake_server.down = True
        for i in range(3000):
            shipper.submit(_event(i, notable=True))
            await _loop_step(shipper)
        dropped = shipper.stats.dropped_overflow
        assert dropped > 0 and shipper.stats.dropped_notable == dropped
        fake_server.down = False
        await shipper.flush()
    sent = _ids(fake_server)
    assert len(sent) + dropped == 3000
    assert sent == sorted(sent) and sent[-1] == 2999  # the newest survive
    (report,) = _health(fake_server)
    assert report["labels"]["health.dropped"] == str(dropped)  # type: ignore[index]
    assert "disk spool" in str(report["message"])


async def test_events_survive_a_restart(fake_server: FakeServer, tmp_path: Path) -> None:
    spool_dir = tmp_path / "spool"
    first, client1 = _shipper(fake_server, spool_dir)
    async with client1:
        await first.open_spool()
        fake_server.down = True
        for i in range(30):
            first.submit(_event(i, notable=True))
            await _loop_step(first)
        await first.aclose(timeout=1)  # server still down: what is in memory goes to disk as well
    assert first.stats.spooled == 30 and first._in_memory() == 0
    fake_server.down = False
    second, client2 = _shipper(fake_server, spool_dir)
    async with client2:
        await second.open_spool()
        assert second.stats.spooled == 30
        assert await second.flush() == 30
    assert _ids(fake_server) == list(range(30))
    assert second.stats.spooled == 0


async def test_unreadable_lines_are_skipped_counted_and_reported(
    fake_server: FakeServer, tmp_path: Path
) -> None:
    spool_dir = tmp_path / "spool"
    spool = Spool(spool_dir, max_bytes=MB)
    spool.open()
    spool.append([(True, _event(i, notable=True)) for i in range(4)])
    seg = spool.segments[0].path
    seg.write_bytes(seg.read_bytes() + b"N\t{torn")
    shipper, client = _shipper(fake_server, spool_dir)
    async with client:
        await shipper.open_spool()
        assert await shipper.flush() == 4
    assert _ids(fake_server) == [0, 1, 2, 3]
    assert shipper.stats.spool_corrupt == 1
    (report,) = _health(fake_server)
    assert report["labels"]["health.dropped"] == "1"  # type: ignore[index]


async def test_unusable_spool_directory_means_memory_only_with_a_warning(
    fake_server: FakeServer, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    shipper, client = _shipper(fake_server, blocker / "spool")
    async with client:
        with caplog.at_level(logging.WARNING, logger="tokiwa.gate.shipper"):
            await shipper.open_spool()
        assert "not usable" in caplog.text and "memory only" in caplog.text
        assert shipper.stats.spool_enabled is False
        for i in range(30):
            shipper.submit(_event(i))
            await _loop_step(shipper)
        assert shipper.stats.dropped_overflow == 10 and len(shipper) == 20  # as before the spool existed
        await shipper.flush()
    assert _ids(fake_server) == list(range(10, 30))


async def test_a_disk_that_stops_working_keeps_events_in_memory(
    fake_server: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    shipper, client = _shipper(fake_server, tmp_path / "spool")
    async with client:
        await shipper.open_spool()
        assert shipper._spool is not None

        def broken(_items: object) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(shipper._spool, "append", broken)
        fake_server.down = True
        with caplog.at_level(logging.WARNING, logger="tokiwa.gate.shipper"):
            for i in range(15):
                shipper.submit(_event(i, notable=True))
                await _loop_step(shipper)
        assert "cannot write to the disk spool" in caplog.text
        assert shipper.stats.spool_errors == 1  # then it waits 60 s instead of retrying on every event
        assert shipper._in_memory() == 15 and shipper.stats.dropped_overflow == 0
        fake_server.down = False
        assert await shipper.flush() == 15
    assert _ids(fake_server) == list(range(15))


async def test_spill_keeps_plain_page_views_going_first(fake_server: FakeServer, tmp_path: Path) -> None:
    """The #55 priority holds on disk too: an attack stays in memory (sent first) while page views are spilled."""
    shipper, client = _shipper(fake_server, tmp_path / "s")
    async with client:
        await shipper.open_spool()
        fake_server.down = True
        shipper.submit(_event(999, notable=True))
        for i in range(15):
            shipper.submit(_event(i))
        await _loop_step(shipper)
        assert shipper.stats.spooled > 0
        assert [e.labels["i"] for e in shipper._notable] == ["999"]
        fake_server.down = False
        await shipper.flush()
    assert sorted(_ids(fake_server)) == [*range(15), 999]


# ------------------------------------------------------------------------------------------ settings
def test_default_spool_directory_follows_the_data_dir(settings: Settings) -> None:
    s = GateSettings(sensor_id="gate/1 weird")
    assert _spool_dir(s) == settings.server.data_dir / "gate-spool-gate_1_weird"
    assert _spool_dir(GateSettings(spool_dir=Path("/var/lib/x"))) == Path("/var/lib/x")
    assert _spool_dir(GateSettings(spool_max_mb=0)) is None
