"""Audit #69 / #122: rotated files are drained completely, copytruncate losses are counted, and the agent resumes
where it stopped (positions saved only after delivery; re-sent lines keep their ids)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tokiwa.sensors import positions
from tokiwa.sensors.logtail import FileTailer


def _write(path: Path, lines: list[str], mode: str = "a") -> None:
    with open(path, mode, encoding="utf-8") as fh:
        fh.writelines(f"{line}\n" for line in lines)


def test_rotation_drains_the_old_file_across_polls(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["start"], "w")
    tailer = FileTailer(log, start_at="beginning", max_bytes_per_poll=64)
    assert tailer.read_lines() == ["start"]
    backlog = [f"old-{i:03d}-" + "x" * 20 for i in range(40)]  # far more than one 64-byte read
    _write(log, backlog)
    os.rename(log, tmp_path / "access.log.1")  # rename-style rotation before we caught up
    _write(log, ["new-1"], "w")
    seen: list[str] = []
    for _ in range(100):
        seen.extend(tailer.read_lines())
        if "new-1" in seen:
            break
    assert seen == [*backlog, "new-1"]  # everything, in order (the old file is finished first)
    tailer.close()


def test_copytruncate_before_catching_up_counts_lost_bytes(tmp_path: Path) -> None:
    log = tmp_path / "app.log"
    _write(log, ["a"], "w")
    tailer = FileTailer(log, start_at="beginning", max_bytes_per_poll=4)
    tailer.read_lines()
    _write(log, ["b" * 30])  # appended, not yet read (max 4 bytes per poll)
    tailer.read_lines()
    os.truncate(log, 0)
    _write(log, ["c"])
    tailer.read_lines()
    assert tailer.truncations == 1 and tailer.dropped_bytes > 0


def test_resume_from_saved_position(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["one", "two"], "w")
    first = FileTailer(log, start_at="end")
    first.read_lines()  # starts at the end
    _write(log, ["three"])
    assert first.read_lines() == ["three"]
    saved = first.position()
    first.close()
    _write(log, ["four", "five"])  # written while the agent was down
    second = FileTailer(log, start_at="end")
    assert saved is not None
    second.resume_from(saved)
    assert second.read_lines() == ["four", "five"]  # not skipped (start_at=end) and not re-read from the top


def test_resume_ignored_for_a_different_or_shorter_file(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    _write(log, ["x" * 50], "w")
    t = FileTailer(log, start_at="beginning")
    t.read_lines()
    saved = t.position()
    t.close()
    os.truncate(log, 0)  # same inode, now shorter than the saved offset (or an inode reused after rotation)
    _write(log, ["fresh"])
    t2 = FileTailer(log, start_at="end")
    assert saved is not None
    t2.resume_from(saved)
    assert t2.read_lines() == ["fresh"]  # read from the start, not from a stale offset


def test_positions_store_round_trip_and_fail_soft(tmp_path: Path) -> None:
    path = tmp_path / "state" / "positions.json"
    positions.save(path, {"/var/log/a.log": (1, 2, 30)})
    assert positions.load(path) == {"/var/log/a.log": (1, 2, 30)}
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    blocker = tmp_path / "file"
    blocker.write_text("x")
    positions.save(blocker / "sub" / "p.json", {"x": (1, 1, 1)})  # no exception
    path.write_text("{broken")
    assert positions.load(path) == {}


async def test_agent_saves_positions_only_after_delivery_and_ids_are_stable(
    tmp_path: Path, settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    from tokiwa.config import AgentSettings
    from tokiwa.sensors.agent import Agent

    log = tmp_path / "access.json"
    line = '{"time":"2026-11-28T10:00:00+00:00","remote_addr":"203.0.113.5","request_method":"GET","request_uri":"/","status":200}'
    _write(log, [line], "w")
    pos_file = tmp_path / "positions.json"

    class FakeShipper:
        def __init__(self, deliver: bool) -> None:
            self.deliver, self.events, self.pending, self.sent, self.dropped = deliver, [], 0, 0, 0

        def submit(self, events):  # type: ignore[no-untyped-def]
            self.events.extend(events)
            self.pending += len(events)

        async def flush(self, *, force: bool = False) -> int:
            if self.deliver:
                self.sent += self.pending
                self.pending = 0
            return 0

        async def aclose(self) -> None:
            return None

    cfg = AgentSettings(
        nginx_json_logs=[str(log)], host_sensor=False, positions_file=pos_file, log_start_at="beginning"
    )

    async def run_once(shipper: FakeShipper) -> FakeShipper:
        agent = Agent(cfg, shipper=shipper)  # type: ignore[arg-type]
        stop = asyncio.Event()
        task = asyncio.create_task(agent.run(stop))
        await asyncio.sleep(0.3)
        stop.set()
        await task
        return shipper

    def lines(shipper: FakeShipper) -> list:  # type: ignore[type-arg]
        return [e for e in shipper.events if e.dataset != "agent.health"]  # health reports are not log lines

    undelivered = await run_once(FakeShipper(deliver=False))
    assert lines(undelivered) and not pos_file.exists()  # nothing delivered: the restart point does not move
    delivered = await run_once(FakeShipper(deliver=True))
    assert pos_file.is_file()
    assert [e.id for e in lines(delivered)] == [e.id for e in lines(undelivered)]  # re-sent line, same id
    _write(log, [line.replace('/"', '/next"')])
    after = await run_once(FakeShipper(deliver=True))
    assert len(lines(after)) == 1  # only the new line, not the whole file again


async def test_dropped_bytes_raise_sensor_health_alert(settings) -> None:  # type: ignore[no-untyped-def]
    from tokiwa.detect.context import DetectionContext
    from tokiwa.detect.detectors.sensor_health import LogParseFailuresDetector
    from tokiwa.schemas.events import Event, EventKind

    health = Event(
        kind=EventKind.CUSTOM,
        dataset="agent.health",
        sensor_id="web-1",
        message="nginx:/var/log/x.log: 900 byte(s) never read",
        labels={
            "health.source": "nginx:/var/log/x.log",
            "health.dropped_bytes": "900",
            "health.unparsed": "0",
        },
    )
    (draft,) = await LogParseFailuresDetector().process(health, DetectionContext(settings))
    assert draft.severity == "medium" and "lost 900 byte" in draft.title and draft.source_ip is None


def test_ids_after_copytruncate_do_not_collide(tmp_path: Path, settings) -> None:  # type: ignore[no-untyped-def]
    """Same inode, offsets restarting at 0: new lines must get new ids (the server skips known ids, #25)."""
    from tokiwa.sensors.logtail import LogSource
    from tokiwa.sensors.nginx import NginxJsonParser
    from tokiwa.sensors.normalize import ParseContext

    def line(path: str) -> str:
        return (
            '{"time":"2026-11-28T10:00:00+00:00","remote_addr":"203.0.113.5","request_method":"GET",'
            f'"request_uri":"{path}","status":200}}'
        )

    log = tmp_path / "access.json"
    _write(log, [line("/a"), line("/b")], "w")
    src = LogSource(FileTailer(log, start_at="beginning"), NginxJsonParser(ParseContext(sensor_id="web-1")))
    first = src.poll_sync()
    os.truncate(log, 0)
    assert src.poll_sync() == []  # truncation noticed (size < read offset)
    _write(log, [line("/c"), line("/d")])  # same positions as /a and /b, different lines
    second = src.poll_sync()
    assert len(first) == 2 and len(second) == 2
    assert not {e.id for e in first} & {e.id for e in second}
