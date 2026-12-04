"""Audit #191: requests in flight are visible in /__tokiwa/health, and a long one is announced once before it ends."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
from gate_helpers import CLIENT_IP, FakeServer, FakeTime, GateFactory, client_for, events_of, http_scope
from test_gate_slow_clients import TrickleClient

from tokiwa.gate.app import Gate
from tokiwa.gate.capture import Exchange
from tokiwa.gate.inflight import InflightTracker
from tokiwa.schemas.events import Event


def _post_scope(path: str = "/upload", ip: str = CLIENT_IP, **headers: bytes) -> dict[str, Any]:
    scope = http_scope(path, path.encode(), ip=ip, method="POST")
    scope["headers"] = [
        *scope["headers"],
        (b"content-length", b"100"),
        *((k.replace("_", "-").encode(), v) for k, v in headers.items()),
    ]
    return scope


async def _start(gate: Gate, app: Any, client: TrickleClient, scope: dict[str, Any]) -> asyncio.Task[None]:
    task = asyncio.create_task(app(scope, client.receive, client.send))
    for _ in range(50):
        await asyncio.sleep(0)
        if len(gate.active):
            break
    return task


def _queued(gate: Gate) -> list[Event]:
    return [*gate.shipper._notable, *gate.shipper._plain]


def _stalled_client() -> TrickleClient:
    return TrickleClient([{"type": "http.request", "body": b"a", "more_body": True}])


async def test_health_shows_the_requests_in_flight(make_gate: GateFactory, fake_time: FakeTime) -> None:
    app, gate = await make_gate(body_idle_timeout_seconds=0, body_total_timeout_seconds=0)
    health = await client_for(app, "127.0.0.1").get("/__tokiwa/health")
    assert health.json()["inflight"]["count"] == 0 and health.json()["inflight"]["oldest_seconds"] == 0

    client = _stalled_client()
    task = await _start(gate, app, client, _post_scope())
    fake_time.advance(42)
    body = (await client_for(app, "127.0.0.1").get("/__tokiwa/health")).json()["inflight"]
    assert body["count"] == 1 and body["oldest_seconds"] == 42.0
    assert body["report_after_seconds"] == 15.0

    client.release.set()
    await asyncio.wait_for(task, 5)
    assert len(gate.active) == 0  # released with the request, also on disconnect


async def test_a_long_request_is_announced_once_with_a_redacted_event(
    make_gate: GateFactory, fake_server: FakeServer, fake_time: FakeTime
) -> None:
    app, gate = await make_gate(
        body_idle_timeout_seconds=0, body_total_timeout_seconds=0, inflight_report_seconds=10
    )
    client = _stalled_client()
    scope = _post_scope(
        "/upload", cookie=b"session=SECRETCOOKIEVALUE", authorization=b"Bearer SECRETBEARER123"
    )
    scope["query_string"] = b"password=SECRETPASSWORD99&x=1"
    task = await _start(gate, app, client, scope)

    assert gate.sweep_inflight() == 0  # not old enough
    fake_time.advance(11)
    assert gate.sweep_inflight() == 1
    fake_time.advance(30)
    assert gate.sweep_inflight() == 0  # once per request
    (event,) = _queued(gate)
    assert event.dataset == "gate.health" and event.kind.value == "custom"
    assert "gate:in_progress" in event.tags and "gate:health" in event.tags
    assert event.labels["health.inflight_age_seconds"] == "11.0"
    assert event.source and event.source.ip == CLIENT_IP
    assert (
        event.http
        and event.http.method == "POST"
        and event.http.path == "/upload"
        and event.http.status is None
    )
    dumped = json.dumps(event.model_dump(mode="json"))
    for secret in ("SECRETCOOKIEVALUE", "SECRETBEARER123", "SECRETPASSWORD99"):
        assert secret not in dumped
    assert "health.dropped" not in event.labels  # the sensor.events_dropped detector must stay quiet

    client.release.set()
    await asyncio.wait_for(task, 5)
    events = await events_of(gate, fake_server)
    final = [e for e in events if e["dataset"] == "gate.http"]
    assert len(final) == 1
    # the finished request carries the id of its announcement, and building the announcement did not change it
    assert final[0]["labels"]["gate.request_id"] == event.labels["gate.request_id"]
    assert "gate:in_progress" not in final[0]["tags"]
    assert final[0]["http"]["duration_ms"] is not None


async def test_a_fast_request_never_produces_an_announcement(
    make_gate: GateFactory, fake_server: FakeServer, upstream: Any, fake_time: FakeTime
) -> None:
    app, gate = await make_gate(inflight_report_seconds=10)
    async with client_for(app) as c:
        assert (await c.get("/html")).status_code == 200
    fake_time.advance(60)
    assert gate.sweep_inflight() == 0 and len(gate.active) == 0
    assert [e["dataset"] for e in await events_of(gate, fake_server)] == ["gate.http"]


async def test_the_tarpit_delay_is_not_a_long_request(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    clock = [0.0]
    tracker = InflightTracker(lambda: clock[0], report_after_seconds=10, max_reports_per_minute=5)
    ex = Exchange("GET", "http", "/", "", [], "203.0.113.5", 1)
    ex.labels["gate.tarpit_ms"] = "30000"  # held on purpose, as the policy says
    tracker.start(ex)
    clock[0] = 35.0
    assert tracker.due() == []  # 35 s - 30 s tarpit = 5 s of real work
    clock[0] = 41.0
    assert len(tracker.due()) == 1


def test_announcements_are_capped_and_counted() -> None:
    clock = [0.0]
    tracker = InflightTracker(lambda: clock[0], report_after_seconds=10, max_reports_per_minute=3)
    for i in range(10):
        tracker.start(Exchange("GET", "http", f"/{i}", "", [], "203.0.113.5", 1))
    clock[0] = 11.0
    assert len(tracker.due()) == 3
    assert tracker.stats.reported == 3 and tracker.stats.suppressed == 7
    clock[0] = 20.0
    assert tracker.due() == []  # the suppressed ones are not retried: one announcement per request at most
    # a new minute, a new budget
    tracker.start(Exchange("GET", "http", "/late", "", [], "203.0.113.5", 1))
    clock[0] = 75.0
    assert len(tracker.due()) == 1
    assert tracker.snapshot()["suppressed"] == 7 and tracker.snapshot()["count"] == 11


async def test_zero_seconds_disables_the_watcher_task(make_gate: GateFactory) -> None:
    _app, gate = await make_gate(inflight_report_seconds=0)
    await gate.start()
    try:
        assert all(t.get_name() != "tokiwa-gate-inflight" for t in gate._tasks)
    finally:
        await gate.stop()


async def test_health_details_stay_private(make_gate: GateFactory) -> None:
    app, _gate = await make_gate()
    public = await httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("8.8.8.8", 1)), base_url="http://x"
    ).get("/__tokiwa/health")
    assert public.json() == {"status": "ok"}  # nothing about in-flight requests for the internet
