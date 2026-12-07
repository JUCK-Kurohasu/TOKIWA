"""The agent's heartbeat (audit #79): sent only when idle, never against the shipper's backoff / ``Retry-After``."""

from __future__ import annotations

import httpx

from tokiwa.config import AgentSettings
from tokiwa.schemas.events import Event, EventKind
from tokiwa.sensors.agent import Agent
from tokiwa.sensors.shipper import HEARTBEAT_PATH, INGEST_PATH, Shipper


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Server:
    """A MockTransport handler that records requests and answers from a script."""

    def __init__(
        self, heartbeat: int = 204, headers: dict[str, str] | None = None, events: int = 200
    ) -> None:
        self.heartbeat, self.headers, self.events = heartbeat, headers or {}, events
        self.paths: list[str] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.paths.append(req.url.path)
        if req.url.path == HEARTBEAT_PATH:
            return httpx.Response(self.heartbeat, headers=self.headers)
        return httpx.Response(self.events, json={"accepted": 1, "alerts": 0}, headers=self.headers)


def _shipper(server: Server, clock: Clock) -> Shipper:
    return Shipper(
        "http://tokiwa.test",
        "tkw_x",
        transport=httpx.MockTransport(server),
        clock=clock,
        wall_clock=clock,
        max_retries=0,
        backoff_base=10.0,
        backoff_max=10.0,
    )


def _event() -> Event:
    return Event(kind=EventKind.CUSTOM, dataset="nginx.access")


async def test_idle_agent_sends_one_heartbeat_per_interval() -> None:
    clock, server = Clock(), Server()
    s = _shipper(server, clock)
    assert await s.heartbeat(60) is False  # one interval after start, not at once
    clock.now += 59
    assert await s.heartbeat(60) is False
    clock.now += 2
    assert await s.heartbeat(60) is True and server.paths == [HEARTBEAT_PATH]
    assert await s.heartbeat(60) is False  # just sent: wait another interval
    clock.now += 61
    assert await s.heartbeat(60) is True and s.heartbeats == 2
    assert await s.heartbeat(0) is False  # off
    await s.aclose()


async def test_events_count_as_contact_so_a_busy_agent_sends_no_heartbeat() -> None:
    clock, server = Clock(), Server()
    s = _shipper(server, clock)
    clock.now += 50
    s.submit([_event()])
    assert await s.flush() == 1
    clock.now += 50  # 100 s since start, 50 s since the events went through
    assert await s.heartbeat(60) is False
    assert server.paths == [INGEST_PATH]
    await s.aclose()


async def test_no_heartbeat_while_events_are_buffered_or_the_flush_is_postponed() -> None:
    clock, server = Clock(), Server(events=500)
    s = _shipper(server, clock)
    clock.now += 100
    s.submit([_event()])
    assert await s.flush() == 0 and s.backing_off  # failed: the shipper waits
    assert await s.heartbeat(60) is False  # in backoff, and events are buffered
    clock.now += 11  # backoff over; the event is still buffered
    assert s.pending == 1 and not s.backing_off
    assert await s.heartbeat(60) is False  # the next flush is the sign of life, not a heartbeat
    assert HEARTBEAT_PATH not in server.paths
    await s.aclose()


async def test_retry_after_on_a_heartbeat_postpones_the_next_flush() -> None:
    clock, server = Clock(), Server(heartbeat=429, headers={"Retry-After": "90"})
    s = _shipper(server, clock)
    clock.now += 100
    assert await s.heartbeat(60) is False
    assert s.backing_off  # the server's wait is honoured by the event flush too
    clock.now += 80
    assert s.backing_off
    clock.now += 11
    assert not s.backing_off
    await s.aclose()


async def test_a_failing_heartbeat_backs_off_and_does_not_hammer() -> None:
    clock = Clock()

    def down(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("unreachable")

    s = Shipper(
        "http://tokiwa.test",
        "tkw_x",
        transport=httpx.MockTransport(down),
        clock=clock,
        backoff_base=10.0,
        backoff_max=10.0,
    )
    clock.now += 100
    assert await s.heartbeat(60) is False and s.backing_off and s.consecutive_failures == 1
    assert await s.heartbeat(60) is False  # still backing off: no second request
    assert s.consecutive_failures == 1
    await s.aclose()


async def test_an_older_server_without_the_route_is_asked_again_in_an_hour() -> None:
    clock, server = Clock(), Server(heartbeat=404)
    s = _shipper(server, clock)
    clock.now += 100
    assert await s.heartbeat(60) is False and not s.backing_off  # events are not held up by it
    clock.now += 500
    assert await s.heartbeat(60) is False
    assert server.paths == [HEARTBEAT_PATH]  # not retried within the hour
    clock.now += 3600
    server.heartbeat = 204
    assert await s.heartbeat(60) is True
    await s.aclose()


async def test_agent_run_loop_sends_the_heartbeat_when_it_has_nothing_else() -> None:
    import asyncio

    server = Server()
    clock = Clock()
    shipper = _shipper(server, clock)
    cfg = AgentSettings(
        host_sensor=False, interval_seconds=0.5, heartbeat_seconds=30.0, persist_positions=False
    )
    agent = Agent(cfg, shipper=shipper, sources=[])
    stop = asyncio.Event()
    task = asyncio.create_task(agent.run(stop))
    await asyncio.sleep(0.2)
    assert server.paths == []  # nothing to send, and not yet due
    clock.now += 31
    await asyncio.sleep(0.8)
    stop.set()
    await task
    assert server.paths == [HEARTBEAT_PATH]  # one heartbeat, no events
