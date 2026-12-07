"""Shipper: Retry-After (#171 / #231 agent side) and splitting a batch that keeps getting HTTP 5xx (#189 4 B).

The decisions pinned here (docs/handoff/2026-12-07-agent-shipper.md):

* only a plain 5xx (not 502/503/504) counts toward a split; connection errors, 429, 503, 401/403 never do;
* an event is dropped only when other events of the same batch were accepted, it fails alone twice and a control
  request is accepted afterwards. A server that is down never loses an event;
* a Retry-After is a deadline for the next flush, not a sleep inside it.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import format_datetime

import httpx
import pytest

from tokiwa.schemas.events import Event, EventKind
from tokiwa.sensors.shipper import (
    ISOLATE_MAX_BLIND_FAILURES,
    PoisonRecord,
    Shipper,
    parse_retry_after,
    poison_health_event,
)

Outcome = int | tuple[int, dict[str, str]] | Exception


def _events(n: int, start: int = 0) -> list[Event]:
    return [Event(kind=EventKind.CUSTOM, dataset="test.x", message=f"m{start + i}") for i in range(n)]


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class Server:
    """Ingest endpoint whose answer depends on the messages in the request (``plan(messages, request_no)``)."""

    def __init__(self, plan: Callable[[list[str], int], Outcome]) -> None:
        self.plan = plan
        self.requests: list[list[str]] = []
        self.accepted: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        messages = [e["message"] for e in json.loads(request.content)["events"]]
        self.requests.append(messages)
        outcome = self.plan(messages, len(self.requests))
        if isinstance(outcome, Exception):
            raise outcome
        headers: dict[str, str] = {}
        if isinstance(outcome, tuple):
            outcome, headers = outcome
        if outcome == 200:
            self.accepted.extend(m for m in messages if m not in self.accepted)
            return httpx.Response(
                200, json={"accepted": len(messages), "alerts": 0, "alert_ids": []}, headers=headers
            )
        return httpx.Response(outcome, json={"detail": "x"}, headers=headers)


def _shipper(server: Server, clock: Clock, **kw) -> tuple[Shipper, list[float]]:  # type: ignore[no-untyped-def]
    sleeps: list[float] = []

    async def sleep(d: float) -> None:
        sleeps.append(d)

    kw.setdefault("max_retries", 1)
    s = Shipper(
        "http://tokiwa.test/",
        "tkw_secret_token",
        transport=httpx.MockTransport(server.handler),
        sleep=sleep,
        clock=clock,
        wall_clock=lambda: 1_700_000_000.0,
        **kw,
    )
    return s, sleeps


def _poisoned(*bad: str) -> Callable[[list[str], int], Outcome]:
    return lambda msgs, n: 500 if any(m in bad for m in msgs) else 200


async def _flush_cycles(s: Shipper, clock: Clock, cycles: int) -> int:
    total = 0
    for _ in range(cycles):
        clock.t += 10_000  # past any backoff
        total += await s.flush()
    return total


# -- Retry-After ------------------------------------------------------------------------------------------
def test_parse_retry_after_forms() -> None:
    now = lambda: 1_700_000_000.0  # noqa: E731
    assert parse_retry_after("120", now=now) == 120.0
    assert parse_retry_after(" 0 ", now=now) == 0.0
    assert parse_retry_after(None, now=now) is None
    assert parse_retry_after("", now=now) is None
    assert parse_retry_after("soon", now=now) is None
    assert parse_retry_after("-5", now=now) is None
    assert parse_retry_after("1.5", now=now) is None  # delta-seconds is an integer
    when = datetime.fromtimestamp(1_700_000_000.0 + 45, tz=UTC)
    assert parse_retry_after(format_datetime(when, usegmt=True), now=now) == pytest.approx(45.0)
    past = datetime.fromtimestamp(1_700_000_000.0 - 45, tz=UTC)
    assert parse_retry_after(format_datetime(past, usegmt=True), now=now) is None


@pytest.mark.parametrize("status", [429, 503])
async def test_retry_after_seconds_sets_the_next_flush_without_sleeping(status: int) -> None:
    server = Server(lambda msgs, n: (status, {"Retry-After": "7"}) if n == 1 else 200)
    clock = Clock()
    s, sleeps = _shipper(server, clock, max_retries=3)
    s.submit(_events(3))
    assert await s.flush() == 0
    assert len(server.requests) == 1 and sleeps == []  # no retry loop, no sleep: the agent keeps tailing
    assert s.pending == 3 and s.backing_off
    clock.t += 6.9
    assert await s.flush() == 0 and len(server.requests) == 1  # still inside the server's window
    clock.t += 0.2
    assert await s.flush() == 3
    await s.aclose()


async def test_retry_after_is_capped_and_http_date_is_read() -> None:
    server = Server(lambda msgs, n: (429, {"Retry-After": "86400"}) if n == 1 else 200)
    clock = Clock()
    s, _ = _shipper(server, clock, retry_after_max=30.0)
    s.submit(_events(1))
    await s.flush()
    assert s.last_retry_after == 30.0
    clock.t += 30.1
    assert await s.flush() == 1
    await s.aclose()

    date = format_datetime(datetime.fromtimestamp(1_700_000_000.0 + 12, tz=UTC), usegmt=True)
    server2 = Server(lambda msgs, n: (503, {"Retry-After": date}) if n == 1 else 200)
    clock2 = Clock()
    s2, _ = _shipper(server2, clock2)
    s2.submit(_events(1))
    await s2.flush()
    assert s2.last_retry_after == pytest.approx(12.0)
    clock2.t += 11
    assert await s2.flush() == 0  # not yet
    clock2.t += 2
    assert await s2.flush() == 1
    await s2.aclose()


async def test_throttle_without_retry_after_keeps_the_exponential_backoff() -> None:
    server = Server(lambda msgs, n: 429 if n < 3 else 200)
    clock = Clock()
    s, sleeps = _shipper(server, clock, max_retries=3)
    s.submit(_events(2))
    assert await s.flush() == 2
    assert len(server.requests) == 3 and len(sleeps) == 2  # unchanged behaviour: retried with backoff
    await s.aclose()


async def test_unparseable_retry_after_falls_back_to_backoff() -> None:
    server = Server(lambda msgs, n: (503, {"Retry-After": "later"}) if n < 3 else 200)
    clock = Clock()
    s, sleeps = _shipper(server, clock, max_retries=3)
    s.submit(_events(1))
    assert await s.flush() == 1 and len(sleeps) == 2 and s.last_retry_after is None
    await s.aclose()


# -- poison events ----------------------------------------------------------------------------------------
async def test_one_poison_event_among_many_is_found_dropped_and_reported() -> None:
    server = Server(_poisoned("m137"))
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=500, max_retries=1)
    reports: list[list[PoisonRecord]] = []
    s.on_poison = reports.append
    events = _events(500)
    s.submit(events)
    # Two cycles of plain 5xx do not split (poison_after_failures=3) and drop nothing.
    assert await _flush_cycles(s, clock, 2) == 0
    assert s.pending == 500 and s.poison_dropped == 0 and not reports
    # The third one splits the batch: everything else is delivered, only the poison event is dropped.
    assert await _flush_cycles(s, clock, 1) == 499
    assert s.pending == 0 and s.poison_dropped == 1
    assert sorted(server.accepted) == sorted(e.message for e in events if e.message != "m137")
    (batch,) = reports
    assert [r.event_id for r in batch] == [events[137].id]
    assert batch[0].kind == "custom" and batch[0].dataset == "test.x" and batch[0].size_bytes > 0
    await s.aclose()


async def test_poison_report_has_ids_and_sizes_but_never_content() -> None:
    secret = "AKIAIOSFODNN7EXAMPLE-hunter2"
    ev = Event(kind=EventKind.HTTP, dataset="nginx.access", message=secret, raw={"line": secret})
    event = poison_health_event(
        [PoisonRecord(ev.id, str(ev.kind), ev.dataset, 321)], sensor_id="web-1", host=None
    )
    dumped = event.model_dump_json()
    assert secret not in dumped
    assert event.dataset == "agent.health" and event.labels["health.type"] == "poison"
    assert event.labels["health.poison_dropped"] == "1"
    assert ev.id in event.labels["health.poison_events"] and "321" in event.labels["health.poison_events"]


async def test_two_poison_events_in_different_halves_are_both_found() -> None:
    server = Server(_poisoned("m3", "m6"))
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=8)
    s.submit(_events(8))
    assert await _flush_cycles(s, clock, 3) == 6
    assert s.pending == 0 and s.poison_dropped == 2
    assert sorted(server.accepted) == sorted(f"m{i}" for i in (0, 1, 2, 4, 5, 7))
    await s.aclose()


async def test_a_server_that_answers_500_to_everything_loses_nothing() -> None:
    server = Server(lambda msgs, n: 500)
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=64)
    s.submit(_events(64))
    await _flush_cycles(s, clock, 12)
    assert s.pending == 64 and s.poison_dropped == 0 and s.rejected == 0
    # Each splitting pass is bounded: the blind-failure limit (a few halves), not one request per event.
    assert max(len(r) for r in server.requests[:1]) == 64
    assert len(server.requests) < 12 * (2 + ISOLATE_MAX_BLIND_FAILURES + 2)
    await s.aclose()


async def test_connection_errors_never_split_or_drop() -> None:
    server = Server(lambda msgs, n: httpx.ConnectError("refused"))
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=16)
    s.submit(_events(16))
    await _flush_cycles(s, clock, 10)
    assert s.pending == 16 and s.poison_dropped == 0
    assert all(len(r) == 16 for r in server.requests)  # never narrowed down to smaller parts
    await s.aclose()


@pytest.mark.parametrize("status", [502, 503, 504])
async def test_proxy_and_overload_statuses_do_not_count_toward_a_split(status: int) -> None:
    server = Server(lambda msgs, n: status)
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=16)
    s.submit(_events(16))
    await _flush_cycles(s, clock, 8)
    assert s.pending == 16 and s.poison_dropped == 0
    assert all(len(r) == 16 for r in server.requests)
    await s.aclose()


async def test_503_with_retry_after_never_splits_even_if_a_poison_event_is_inside() -> None:
    server = Server(lambda msgs, n: (503, {"Retry-After": "1"}) if "m2" in msgs else 200)
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=8)
    s.submit(_events(8))
    await _flush_cycles(s, clock, 8)
    assert s.pending == 8 and s.poison_dropped == 0 and all(len(r) == 8 for r in server.requests)
    await s.aclose()


async def test_a_batch_that_only_failed_for_its_size_is_delivered_without_drops() -> None:
    server = Server(lambda msgs, n: 500 if len(msgs) > 4 else 200)  # e.g. a handler timeout on big batches
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=16)
    s.submit(_events(16))
    assert await _flush_cycles(s, clock, 3) == 16
    assert s.poison_dropped == 0 and s.pending == 0
    await s.aclose()


async def test_a_transient_500_on_the_lone_event_does_not_drop_it() -> None:
    seen = {"m5": 0}

    def plan(msgs: list[str], n: int) -> Outcome:
        if "m5" in msgs and len(msgs) > 1:
            return 500  # as part of a larger request it keeps failing ...
        if msgs == ["m5"]:
            seen["m5"] += 1
            return 500 if seen["m5"] == 1 else 200  # ... alone it fails once, then the server is fine
        return 200

    server = Server(plan)
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=8)
    s.submit(_events(8))
    assert await _flush_cycles(s, clock, 3) == 8
    assert s.poison_dropped == 0 and sorted(server.accepted) == sorted(f"m{i}" for i in range(8))
    await s.aclose()


async def test_nothing_is_dropped_when_the_control_request_fails() -> None:
    state = {"alive": True}

    def plan(msgs: list[str], n: int) -> Outcome:
        if not state["alive"]:
            return 500
        if "m1" in msgs:
            return 500
        # The server dies right after it accepted m0 and before the control request comes in.
        if msgs == ["m0"]:
            state["alive"] = False
        return 200

    server = Server(plan)
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=2)
    s.submit(_events(2))
    # m0 accepted (server then dies); m1 alone fails again; the control (m0 re-sent) fails: no proof, no drop.
    await _flush_cycles(s, clock, 3)
    assert s.poison_dropped == 0
    assert "m1" in {e.message for e in s._buffer}
    await s.aclose()


async def test_a_single_event_batch_is_not_dropped_without_a_witness() -> None:
    server = Server(_poisoned("m0"))
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=1)
    s.submit(_events(1))
    await _flush_cycles(s, clock, 10)
    assert s.pending == 1 and s.poison_dropped == 0  # no other event proves the server is healthy
    # Once more events are queued behind it the front batch is a real batch again... of size 1 here, so it stays.
    await s.aclose()


async def test_splitting_can_be_switched_off() -> None:
    server = Server(_poisoned("m3"))
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=8, poison_after_failures=0)
    s.submit(_events(8))
    await _flush_cycles(s, clock, 6)
    assert s.pending == 8 and s.poison_dropped == 0 and all(len(r) == 8 for r in server.requests)
    await s.aclose()


async def test_the_failure_count_restarts_when_the_front_of_the_buffer_changes() -> None:
    state = {"up": False}
    server = Server(lambda msgs, n: 200 if state["up"] else 500)
    clock = Clock()
    s, _ = _shipper(server, clock, batch_size=4, max_buffer=4)
    s.submit(_events(4))
    await _flush_cycles(s, clock, 2)  # two failing cycles for m0..m3
    s.submit(_events(1, start=4))  # the buffer is full: m0 is dropped, the front batch is another one now
    assert await s.flush() == 0
    state["up"] = True
    clock.t += 10_000
    assert await s.flush() == 4 and s.poison_dropped == 0
    await s.aclose()
