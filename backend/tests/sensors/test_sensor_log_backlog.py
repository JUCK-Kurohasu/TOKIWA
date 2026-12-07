"""Audit #196 / #200: copytruncate fingerprint, backlog at startup, periodic per-source stats, catch-up polling."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from tokiwa.config import AgentSettings
from tokiwa.db.session import session_scope
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.detectors.sensor_health import (
    EventsDroppedDetector,
    LogGapAtStartDetector,
    LogLagDetector,
    LogParseFailuresDetector,
)
from tokiwa.pipeline.store import event_to_row
from tokiwa.schemas.events import Event
from tokiwa.sensors import positions
from tokiwa.sensors.agent import Agent
from tokiwa.sensors.log_source_stats import latest_log_source_stats
from tokiwa.sensors.logtail import FileTailer, LogSource
from tokiwa.sensors.nginx import NginxJsonParser
from tokiwa.sensors.normalize import ParseContext
from tokiwa.sensors.shipper import PoisonRecord
from tokiwa.util import utcnow


def _write(path: Path, lines: list[str], mode: str = "a") -> None:
    with open(path, mode, encoding="utf-8") as fh:
        fh.writelines(f"{line}\n" for line in lines)


def _nginx(path: str) -> str:
    return json.dumps(
        {
            "time": "2026-11-28T10:00:00+00:00",
            "remote_addr": "203.0.113.5",
            "request_method": "GET",
            "request_uri": path,
            "status": 200,
        }
    )


# -- copytruncate: first-bytes fingerprint ----------------------------------------------------------------
def test_copytruncate_that_regrows_past_the_offset_is_detected(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    _write(log, ["first-line-AAAA", "second-line-AAAA"], "w")
    tailer = FileTailer(log, start_at="beginning")
    assert tailer.read_lines() == ["first-line-AAAA", "second-line-AAAA"]
    os.truncate(log, 0)  # logrotate copytruncate ...
    _write(
        log, ["other-line-BBBB", "other-line-CCCC", "other-line-DDDD", "other-line-EEEE"]
    )  # ... regrown past
    assert os.path.getsize(log) > 32  # the old read offset: the size check alone sees nothing
    assert tailer.read_lines()[0] == "other-line-BBBB"  # read from the start
    assert tailer.truncations == 1
    # Fingerprint was renewed: appends are plain appends again.
    _write(log, ["next"])
    assert tailer.read_lines() == ["next"] and tailer.truncations == 1


def test_appending_never_looks_like_a_rewrite(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    _write(log, ["x"], "w")  # shorter than the fingerprint window: it is extended as the file grows
    tailer = FileTailer(log, start_at="beginning")
    got: list[str] = []
    for i in range(300):
        _write(log, [f"line-{i:04d}-" + "y" * 40])
        got.extend(tailer.read_lines())
    assert got[0] == "x" and len(got) == 301 and tailer.truncations == 0 and tailer.dropped_bytes == 0


def test_rewrite_while_stopped_is_noticed_through_the_saved_fingerprint(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    _write(log, ["old-line-AAAA"] * 3, "w")
    first = FileTailer(log, start_at="beginning")
    first.read_lines()
    saved = first.checkpoint()
    first.close()
    assert saved is not None and saved.head_len > 0 and saved.size == os.path.getsize(log)
    os.truncate(log, 0)
    _write(log, ["new-line-BBBB"] * 6)  # same inode, bigger than the saved offset
    second = FileTailer(log, start_at="end")
    second.resume_from(saved)
    assert second.read_lines()[0] == "new-line-BBBB"  # not "continue at the old offset"
    assert second.truncations == 1


def test_resume_still_works_with_a_plain_three_tuple(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    _write(log, ["one", "two"], "w")
    t = FileTailer(log, start_at="beginning")
    t.read_lines()
    pos = t.position()
    t.close()
    _write(log, ["three"])
    t2 = FileTailer(log, start_at="end")
    assert pos is not None
    t2.resume_from(pos)
    assert t2.read_lines() == ["three"]


# -- positions file ---------------------------------------------------------------------------------------
def test_positions_file_reads_old_and_new_entries(tmp_path: Path) -> None:
    path = tmp_path / "positions.json"
    path.write_text(
        json.dumps(
            {"/a": [1, 2, 30], "/b": [1, 3, 40, 100, 64, "abc"], "/c": [1, 2], "/d": "x", "/e": [1] * 9}
        )
    )
    assert positions.load(path) == {"/a": (1, 2, 30), "/b": (1, 3, 40)}
    cks = positions.load_checkpoints(path)
    assert cks["/a"] == positions.Checkpoint(1, 2, 30) and cks["/a"].size is None
    assert cks["/b"] == positions.Checkpoint(1, 3, 40, 100, 64, "abc")
    positions.save(path, {"/a": cks["/a"], "/b": cks["/b"]})
    assert positions.load_checkpoints(path) == cks
    positions.save(path, {"/old": (4, 5, 6)})  # plain tuples are still accepted
    assert positions.load(path) == {"/old": (4, 5, 6)}


# -- backlog at startup -----------------------------------------------------------------------------------
def _checkpoint_of(path: Path, *, read: bool = True) -> positions.Checkpoint:
    t = FileTailer(path, start_at="beginning")
    if read:
        t.read_lines()
    ck = t.checkpoint()
    t.close()
    assert ck is not None
    return ck


def test_assess_same_file_with_unwritten_backlog(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["aaaa"], "w")
    ck = _checkpoint_of(log)
    _write(log, ["bbbbbbbbb"])  # 10 bytes written while stopped
    a = positions.assess(log, ck)
    assert (a.state, a.unread_bytes, a.missed_bytes) == ("same", 10, 0)


def test_assess_first_start_reports_skipped_or_unread(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["x" * 99], "w")
    assert positions.assess(log, None, start_at="end").skipped_bytes == 100
    a = positions.assess(log, None, start_at="beginning")
    assert a.unread_bytes == 100 and a.skipped_bytes == 0
    assert positions.assess(tmp_path / "nope.log", None).state == "new"


def test_assess_rotated_away_finds_the_old_file_by_identity(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["read-already"], "w")
    ck = _checkpoint_of(log)
    _write(log, ["unread-1", "unread-2"])
    os.rename(log, tmp_path / "access.log.1")
    _write(log, ["fresh"], "w")
    a = positions.assess(log, ck)
    assert a.state == "rotated" and a.unread_bytes == 6  # the new file is read from its start
    assert a.rotated_path == str(tmp_path / "access.log.1")
    assert a.rotated_unread_bytes == a.missed_bytes == 18  # the restarted agent does not read the old file


def test_assess_rotated_and_gone_uses_the_saved_size_as_a_lower_bound(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["a" * 9], "w")
    t = FileTailer(log, start_at="beginning")
    t.read_lines()
    pos = t.position()
    t.close()
    assert pos is not None
    # 20 bytes were in the file (10 read, 10 more written) when the position was saved.
    ck = positions.Checkpoint(*pos, size=pos[2] + 10)
    os.rename(log, tmp_path / "archived.gz")  # moved away (name unrelated to the log): not found by the scan
    _write(log, ["new"], "w")
    a = positions.assess(log, ck)
    assert a.state == "rotated" and a.rotated_path is None and a.missed_bytes == 10
    # Without a size in the saved entry the loss cannot be told.
    unknown = positions.assess(log, positions.Checkpoint(ck.dev, ck.ino, ck.offset))
    assert unknown.missed_bytes is None and unknown.state == "rotated"
    gone = positions.assess(tmp_path / "missing.log", ck)
    assert gone.state == "missing" and gone.unread_bytes == 0


def test_assess_truncated_in_place(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["line-AAAA"] * 4, "w")
    ck = _checkpoint_of(log)
    os.truncate(log, 0)
    _write(log, ["line-BBBB"] * 9)  # regrown past the saved offset: only the head fingerprint tells
    a = positions.assess(log, ck)
    assert a.state == "truncated" and a.unread_bytes == os.path.getsize(log)


def test_startup_event_carries_the_numbers_not_log_content(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["x"], "w")
    src = LogSource(FileTailer(log), NginxJsonParser(ParseContext(sensor_id="web-1")))
    ev = src.startup_event(
        positions.ResumeAssessment("rotated", unread_bytes=5, missed_bytes=77, rotated_path=str(log) + ".1")
    )
    assert ev.dataset == "agent.health" and ev.labels["health.type"] == "startup"
    assert ev.labels["health.missed_bytes"] == "77" and ev.labels["health.missed_known"] == "true"
    assert ev.labels["health.unread_bytes"] == "5" and ev.sensor_id == "web-1"
    unknown = src.startup_event(positions.ResumeAssessment("truncated", unread_bytes=5, missed_bytes=None))
    assert unknown.labels["health.missed_known"] == "false"


# -- stats ------------------------------------------------------------------------------------------------
class _Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def test_stats_event_interval_labels_and_lag(tmp_path: Path) -> None:
    log = tmp_path / "access.json"
    _write(log, [_nginx("/a"), "not json", _nginx("/b")], "w")
    clock = _Clock()
    src = LogSource(
        FileTailer(log, start_at="beginning", max_bytes_per_poll=60),
        NginxJsonParser(ParseContext(sensor_id="web-1")),
        stats_seconds=60,
        clock=clock,
    )
    src.poll_sync()  # reads only a little of the file
    first = src.stats_event()
    assert first is not None and first.labels["health.type"] == "stats"
    assert int(first.labels["health.lag_bytes"]) > 0  # more in the file than was read
    assert int(first.labels["health.size_bytes"]) == os.path.getsize(log)
    assert src.stats_event() is None  # not due yet
    clock.t += 61
    while src.tailer.pending_bytes():
        src.poll_sync()
    second = src.stats_event()
    assert second is not None
    assert second.labels["health.lag_bytes"] == "0" and second.labels["health.lines"] == "3"
    assert second.labels["health.unparsed_total"] == "1" and second.labels["health.errors_total"] == "0"
    assert LogSource(FileTailer(log), NginxJsonParser(ParseContext()), stats_seconds=0).stats_event() is None


async def test_stats_events_do_not_trigger_the_parse_failure_detector(settings) -> None:  # type: ignore[no-untyped-def]
    log = Path(settings.server.data_dir) / "s.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    _write(log, ["not json"] * 3, "w")
    src = LogSource(
        FileTailer(log, start_at="beginning"), NginxJsonParser(ParseContext(sensor_id="w")), stats_seconds=60
    )
    src.poll_sync()
    stats = src.stats_event()
    assert stats is not None and int(stats.labels["health.unparsed_total"]) == 3
    ctx = DetectionContext(settings)
    assert (
        await LogParseFailuresDetector().process(stats, ctx) == []
    )  # cumulative counters are not new problems
    parse = src.health_event()
    assert parse is not None and parse.labels["health.type"] == "parse"
    assert len(await LogParseFailuresDetector().process(parse, ctx)) == 1


async def test_health_detectors(settings) -> None:  # type: ignore[no-untyped-def]
    ctx = DetectionContext(settings)

    def health(**labels: str) -> Event:
        return Event(
            kind="custom",  # type: ignore[arg-type]
            dataset="agent.health",
            sensor_id="web-1",
            message="m",
            labels={"health.source": "nginx:/var/log/a.log", **labels},
        )

    limit = settings.agent.log_lag_alert_bytes
    assert limit > 0
    assert (
        await LogLagDetector().process(health(**{"health.type": "stats", "health.lag_bytes": "5"}), ctx) == []
    )
    (lag,) = await LogLagDetector().process(
        health(**{"health.type": "stats", "health.lag_bytes": str(limit)}), ctx
    )
    assert lag.severity == "medium" and lag.source_ip is None
    assert (
        await LogLagDetector().process(
            health(**{"health.type": "parse", "health.lag_bytes": str(limit)}), ctx
        )
        == []
    )

    startup = {"health.type": "startup", "health.missed_known": "true", "health.missed_bytes": "900"}
    (gap,) = await LogGapAtStartDetector().process(health(**startup), ctx)
    assert "900" in gap.title and gap.source_ip is None
    unknown = {**startup, "health.missed_known": "false", "health.missed_bytes": "0"}
    assert await LogGapAtStartDetector().process(health(**unknown), ctx) == []
    none = {**startup, "health.missed_bytes": "0"}
    assert await LogGapAtStartDetector().process(health(**none), ctx) == []

    poison = {"health.type": "poison", "health.poison_dropped": "2"}
    (dropped,) = await EventsDroppedDetector().process(health(**poison), ctx)
    assert "2 event" in dropped.title and dropped.source_ip is None
    assert (
        await EventsDroppedDetector().process(health(**{**poison, "health.poison_dropped": "0"}), ctx) == []
    )


async def test_lag_detector_can_be_switched_off(settings) -> None:  # type: ignore[no-untyped-def]
    settings.agent.log_lag_alert_bytes = 0
    e = Event(
        kind="custom",  # type: ignore[arg-type]
        dataset="agent.health",
        labels={"health.type": "stats", "health.lag_bytes": "999999999999", "health.source": "x"},
    )
    assert await LogLagDetector().process(e, DetectionContext(settings)) == []


# -- server: newest numbers per sensor and source ---------------------------------------------------------
async def test_latest_log_source_stats(db: Any) -> None:
    now = utcnow()

    def stats(sensor: str, source: str, lag: int, age: int, **extra: str) -> Event:
        return Event(
            timestamp=now - timedelta(seconds=age),
            kind="custom",  # type: ignore[arg-type]
            dataset="agent.health",
            sensor_id=sensor,
            labels={
                "health.type": "stats",
                "health.source": source,
                "health.parser": "nginx",
                "health.lag_bytes": str(lag),
                "health.lines": "7",
                **extra,
            },
        )

    startup = Event(
        timestamp=now - timedelta(seconds=500),
        kind="custom",  # type: ignore[arg-type]
        dataset="agent.health",
        sensor_id="web-1",
        labels={
            "health.type": "startup",
            "health.source": "nginx:/a.log",
            "health.resume_state": "rotated",
            "health.unread_bytes": "12",
            "health.missed_known": "true",
            "health.missed_bytes": "34",
            "health.rotated_path": "/a.log.1",
            "health.rotated_unread_bytes": "34",
        },
    )
    events = [
        stats("web-1", "nginx:/a.log", 999, 300),  # older: loses
        stats("web-1", "nginx:/a.log", 5, 60, **{"health.size_bytes": "oops"}),  # newest; garbage is coerced
        stats("web-1", "nginx:/b.log", 0, 90),
        stats("web-2", "nginx:/a.log", 1, 30),
        stats("web-1", "nginx:/old.log", 1, 7 * 3600),  # outside the window
        startup,
        Event(timestamp=now, kind="custom", dataset="agent.health", sensor_id="web-1", labels={}),  # type: ignore[arg-type]
        Event(
            timestamp=now,
            kind="custom",
            dataset="other.dataset",
            sensor_id="web-1",
            labels={"health.type": "stats"},
        ),  # type: ignore[arg-type]
    ]
    async with session_scope() as s:
        s.add_all(event_to_row(e) for e in events)
    async with session_scope() as s:
        out = await latest_log_source_stats(s)
        one = await latest_log_source_stats(s, sensor_id="web-2")
    assert [(o.sensor_id, o.source, o.lag_bytes) for o in out] == [
        ("web-1", "nginx:/a.log", 5),
        ("web-1", "nginx:/b.log", 0),
        ("web-2", "nginx:/a.log", 1),
    ]
    a = out[0]
    assert a.lines == 7 and a.size_bytes == 0 and a.parser == "nginx"
    assert a.startup is not None and a.startup.missed_bytes == 34 and a.startup.rotated_path == "/a.log.1"
    assert out[1].startup is None
    assert [o.sensor_id for o in one] == ["web-2"]


# -- agent: startup report, catch-up polling, poison report ---------------------------------------------------
class _FakeShipper:
    def __init__(self, *, pending: int = 0, backing_off: bool = False) -> None:
        self.events: list[Event] = []
        self.pending, self.sent, self.dropped = pending, 0, 0
        self.backing_off = backing_off
        self.on_poison: Any = None

    def submit(self, events):  # type: ignore[no-untyped-def]
        self.events.extend(events)

    async def flush(self, *, force: bool = False) -> int:
        return 0

    async def aclose(self) -> None:
        return None


async def _run_agent(agent: Agent, seconds: float) -> None:
    stop = asyncio.Event()
    task = asyncio.create_task(agent.run(stop))
    await asyncio.sleep(seconds)
    stop.set()
    await task


def _backlog_agent(tmp_path: Path, shipper: _FakeShipper, **cfg: Any) -> tuple[Agent, Path]:
    log = tmp_path / "access.json"
    _write(log, [_nginx(f"/{i}") for i in range(200)], "w")
    settings = AgentSettings(
        host_sensor=False,
        positions_file=tmp_path / "pos.json",
        log_start_at="beginning",
        log_poll_seconds=30,  # without catch-up the second poll comes 30 s later
        interval_seconds=30,
        **cfg,
    )
    src = LogSource(
        FileTailer(log, start_at="beginning", max_bytes_per_poll=2000),
        NginxJsonParser(ParseContext(sensor_id="web-1")),
        stats_seconds=settings.log_stats_seconds,
    )
    return Agent(settings, sources=[src], shipper=shipper), log  # type: ignore[arg-type]


def _log_events(shipper: _FakeShipper) -> list[Event]:
    return [e for e in shipper.events if e.dataset != "agent.health"]


async def test_backlog_is_read_without_waiting_for_the_next_interval(tmp_path: Path) -> None:
    shipper = _FakeShipper()
    agent, _ = _backlog_agent(tmp_path, shipper)
    await _run_agent(agent, 1.0)
    assert len(_log_events(shipper)) == 200  # many polls of 2000 bytes, back to back
    first = [e for e in shipper.events if e.labels.get("health.type") == "stats"]
    assert first and first[0].labels["health.source"].startswith("nginx:")


async def test_catch_up_can_be_switched_off_and_is_bounded(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    off = _FakeShipper()
    agent, _ = _backlog_agent(tmp_path / "a", off, log_catchup_max_polls=0)
    await _run_agent(agent, 0.6)
    assert 0 < len(_log_events(off)) < 200  # one poll only, the next one is 30 s away

    (tmp_path / "b").mkdir()
    bounded = _FakeShipper()
    agent2, _ = _backlog_agent(tmp_path / "b", bounded, log_catchup_max_polls=3)
    await _run_agent(agent2, 0.6)
    assert 0 < len(_log_events(bounded)) < 200  # at most 1 + 3 polls in a row, then it waits for the interval


@pytest.mark.parametrize("kw", [{"pending": 30_000}, {"backing_off": True}])
async def test_no_catch_up_while_the_shipper_cannot_keep_up(tmp_path: Path, kw: dict[str, Any]) -> None:
    shipper = _FakeShipper(**kw)
    agent, _ = _backlog_agent(tmp_path, shipper)  # max_buffer_events 50 000: 30 000 is more than half
    await _run_agent(agent, 0.6)
    assert 0 < len(_log_events(shipper)) < 200


async def test_agent_reports_the_unread_backlog_at_startup(tmp_path: Path) -> None:
    log = tmp_path / "access.json"
    _write(log, [_nginx("/1")], "w")
    pos_file = tmp_path / "pos.json"
    cfg = AgentSettings(
        host_sensor=False, nginx_json_logs=[log], positions_file=pos_file, log_start_at="beginning"
    )

    class Delivering(_FakeShipper):
        async def flush(self, *, force: bool = False) -> int:
            self.pending = 0
            return 0

    first = Delivering()
    await _run_agent(Agent(cfg, shipper=first), 0.3)  # type: ignore[arg-type]
    assert pos_file.is_file()
    saved = json.loads(pos_file.read_text())[str(log)]
    assert len(saved) == 6 and saved[3] == len(_nginx("/1")) + 1  # position + size + head fingerprint

    _write(log, [_nginx("/2"), _nginx("/3")])  # while the agent is stopped
    second = Delivering()
    await _run_agent(Agent(cfg, shipper=second), 0.3)  # type: ignore[arg-type]
    (startup,) = [e for e in second.events if e.labels.get("health.type") == "startup"]
    assert startup.labels["health.resume_state"] == "same"
    assert startup.labels["health.unread_bytes"] == str(2 * (len(_nginx("/2")) + 1))
    assert startup.labels["health.missed_bytes"] == "0"
    assert len(_log_events(second)) == 2


async def test_poison_reports_become_agent_health_events(tmp_path: Path) -> None:
    shipper = _FakeShipper()
    agent = Agent(AgentSettings(host_sensor=False), sources=[], shipper=shipper)  # type: ignore[arg-type]
    agent._on_poison([PoisonRecord("abc123", "custom", "test.x", 4242)])
    events = await agent.collect()
    (ev,) = [e for e in events if e.labels.get("health.type") == "poison"]
    assert ev.sensor_id == agent.sensor_id and ev.labels["health.poison_dropped"] == "1"
    assert await agent.collect() == []  # reported once
    await _run_agent(agent, 0.2)
    assert shipper.on_poison == agent._on_poison  # run() wires the shipper to the agent
