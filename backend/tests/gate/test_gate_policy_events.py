"""Audit #190 / #139 (5): the Gate tells operators and the server when its policy path is not doing its job.

- #190: with no server-confirmed policy for ``server_degraded_after_minutes``, ``/__tokiwa/health`` says ``degraded``
  (HTTP 200 kept: Docker's HEALTHCHECK reads the status code) - to operators only; once the server answers again a
  ``gate.health`` event says how long the Gate ran without a confirmed policy.
- #139 (5): a policy older than the one in force (replay / clock step) and one that drops most blocks or every decoy
  are reported (not refused).
- Server side: ``sensor.gate_policy_health`` turns those reports into alerts without a source IP, and ignores reports
  sent with a token that lacks the gate scope (the labels are the sender's).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import httpx
from gate_helpers import FakeServer, FakeTime, client_for
from sqlalchemy import select

from tokiwa.cli import _create_token
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.gate.policy import OUTAGE_REPORT_MIN_SECONDS, PolicyEvent, PolicyManager
from tokiwa.schemas.events import Event
from tokiwa.schemas.response import DecoyRoute, GatePolicy

HEALTH = "/__tokiwa/health"


def _queued(gate: Any) -> list[Event]:
    return [*gate.shipper._notable, *gate.shipper._plain]


def _policy_events(gate: Any, kind: str) -> list[Event]:
    return [e for e in _queued(gate) if e.labels.get("health.policy_event") == kind]


def _manager(fake_server: FakeServer, fake_time: FakeTime) -> tuple[PolicyManager, list[PolicyEvent]]:
    seen: list[PolicyEvent] = []
    client = httpx.AsyncClient(transport=httpx.MockTransport(fake_server.handler))
    m = PolicyManager(client, "http://tokiwa.test", "tkw_x", clock=fake_time.clock, on_event=seen.append)  # type: ignore[arg-type]
    return m, seen


# ----------------------------------------------------------------------------------------------- #190 health


async def test_health_degrades_after_the_threshold_and_recovers(
    make_gate: Any, fake_server: FakeServer, fake_time: FakeTime
) -> None:
    fake_server.set_policy("v1", blocked=["198.51.100.7"])
    app, gate = await make_gate(server_degraded_after_minutes=5)
    async with client_for(app, "127.0.0.1") as c:
        assert (await c.get(HEALTH)).json()["status"] == "ok"

        fake_server.policy_status = 503
        await gate.policy.refresh()
        fake_time.advance(4 * 60)
        await gate.policy.refresh()
        assert (await c.get(HEALTH)).json()["status"] == "ok"  # under the threshold

        fake_time.advance(2 * 60)
        await gate.policy.refresh()
        r = await c.get(HEALTH)
        assert r.status_code == 200  # Docker's HEALTHCHECK reads the code; the body says degraded
        body = r.json()
        assert body["status"] == "degraded"
        assert any(reason.startswith("policy_unconfirmed") for reason in body["degraded"])

        fake_server.policy_status = 200
        await gate.policy.refresh()
        assert (await c.get(HEALTH)).json()["status"] == "ok"


async def test_degraded_is_not_shown_to_the_internet(
    make_gate: Any, fake_server: FakeServer, fake_time: FakeTime
) -> None:
    fake_server.set_policy("v1")
    app, gate = await make_gate(server_degraded_after_minutes=1)
    fake_server.policy_status = 503
    fake_time.advance(120)
    await gate.policy.refresh()
    async with client_for(
        app, "8.8.8.8"
    ) as c:  # a global address (203.0.113.0/24 counts as private in Python)
        body = (await c.get(HEALTH)).json()
    assert body == {"status": "ok"}  # telling an attacker "cut off from the server" would help them


async def test_zero_disables_degraded(make_gate: Any, fake_server: FakeServer, fake_time: FakeTime) -> None:
    fake_server.set_policy("v1")
    app, gate = await make_gate(server_degraded_after_minutes=0)
    fake_server.policy_status = 503
    fake_time.advance(3600)
    await gate.policy.refresh()
    async with client_for(app, "127.0.0.1") as c:
        assert (await c.get(HEALTH)).json()["status"] == "ok"


# ----------------------------------------------------------------------------------------------- #190 outage event


async def test_outage_is_reported_once_the_server_answers_again(
    make_gate: Any, fake_server: FakeServer, fake_time: FakeTime
) -> None:
    fake_server.set_policy("v1", blocked=["198.51.100.7"])
    _app, gate = await make_gate()
    fake_server.policy_status = 503
    await gate.policy.refresh()
    fake_time.advance(10 * 60)
    await gate.policy.refresh()
    assert _policy_events(gate, "outage") == []  # nothing while the outage lasts (the server cannot hear it)

    fake_server.policy_status = 200
    await gate.policy.refresh()
    (event,) = _policy_events(gate, "outage")
    assert event.dataset == "gate.health" and event.source is None
    assert int(event.labels["health.policy_outage_seconds"]) >= 600
    assert (
        int(event.labels["health.policy_held_seconds"]) >= 590
    )  # it kept enforcing the policy it had fetched
    assert "503" in event.labels["health.policy_outage_cause"]
    assert gate.policy.stats()["outages"] == 1


async def test_a_short_gap_is_not_an_outage(
    make_gate: Any, fake_server: FakeServer, fake_time: FakeTime
) -> None:
    fake_server.set_policy("v1")
    _app, gate = await make_gate()
    fake_server.policy_status = 503
    await gate.policy.refresh()
    fake_time.advance(OUTAGE_REPORT_MIN_SECONDS / 2)
    fake_server.policy_status = 200
    await gate.policy.refresh()
    assert _policy_events(gate, "outage") == []


async def test_a_start_without_any_server_counts_as_no_policy(
    make_gate: Any, fake_server: FakeServer, fake_time: FakeTime
) -> None:
    fake_server.set_policy("v1")
    fake_server.policy_status = 503
    _app, gate = await make_gate()  # first fetch fails: nothing in force
    fake_time.advance(5 * 60)
    fake_server.policy_status = 200
    await gate.policy.refresh()
    (event,) = _policy_events(gate, "outage")
    assert int(event.labels["health.policy_none_seconds"]) >= 290


# ----------------------------------------------------------------------------------------------- #139 (5)


async def test_an_older_policy_is_reported_as_rollback_but_still_applied(
    fake_server: FakeServer, fake_time: FakeTime
) -> None:
    m, seen = _manager(fake_server, fake_time)
    first = fake_server.set_policy("v2", blocked=["198.51.100.7"])
    assert await m.refresh() is True
    fake_server.policy = GatePolicy(version="v1", generated_at=first.generated_at - timedelta(hours=1))
    assert await m.refresh() is True
    (event,) = [e for e in seen if e.kind == "rollback"]
    assert event.labels["health.policy_previous_version"] == "v2"
    assert int(event.labels["health.policy_rollback_seconds"]) == 3600
    assert (
        m.current.version == "v1"
    )  # reported, not refused (a corrected server clock must not freeze the Gate)


async def test_wiping_the_blocks_is_reported_as_purge(fake_server: FakeServer, fake_time: FakeTime) -> None:
    m, seen = _manager(fake_server, fake_time)
    fake_server.set_policy("v1", blocked=[f"198.51.100.{i}" for i in range(1, 9)])
    await m.refresh()
    fake_server.set_policy("v2", blocked=[])
    await m.refresh()
    (event,) = [e for e in seen if e.kind == "purge"]
    assert "blocked 8 -> 0" in event.labels["health.policy_purge"]


async def test_dropping_a_few_blocks_is_not_a_purge(fake_server: FakeServer, fake_time: FakeTime) -> None:
    m, seen = _manager(fake_server, fake_time)
    fake_server.set_policy("v1", blocked=[f"198.51.100.{i}" for i in range(1, 9)])
    await m.refresh()
    fake_server.set_policy("v2", blocked=[f"198.51.100.{i}" for i in range(1, 5)])
    await m.refresh()
    fake_server.set_policy(
        "v3", blocked=["198.51.100.1", "198.51.100.2"]
    )  # 3 blocks before: under the minimum
    await m.refresh()
    assert [e for e in seen if e.kind == "purge"] == []


async def test_losing_every_decoy_is_reported_as_purge(fake_server: FakeServer, fake_time: FakeTime) -> None:
    m, seen = _manager(fake_server, fake_time)
    decoy = DecoyRoute(
        asset_id="asset-env", kind="decoy_path", path="/.env", body="AWS_ACCESS_KEY_ID=TKWDECOY0001\n"
    )
    fake_server.set_policy("v1", decoys=[decoy])
    await m.refresh()
    fake_server.set_policy("v2", decoys=[])
    await m.refresh()
    (event,) = [e for e in seen if e.kind == "purge"]
    assert "decoys 1 -> 0" in event.labels["health.policy_purge"]


async def test_the_saved_copy_read_at_start_is_not_compared(
    fake_server: FakeServer, fake_time: FakeTime
) -> None:
    m, seen = _manager(fake_server, fake_time)
    fake_server.set_policy("v1", blocked=[f"198.51.100.{i}" for i in range(1, 9)])
    await m.refresh()
    m.apply(
        GatePolicy(version="v0", generated_at=fake_server.policy.generated_at - timedelta(days=1)), now=None
    )
    assert [e.kind for e in seen] == ["rollback", "purge"]  # a fresh answer is compared ...
    seen.clear()
    m.apply(
        GatePolicy(version="cached", generated_at=fake_server.policy.generated_at - timedelta(days=2)),
        now=fake_server.policy.generated_at,
    )
    assert seen == []  # ... the copy read back from disk at start-up is not


# ----------------------------------------------------------------------------------------------- server side


def _report(kind: str, **labels: str) -> dict[str, Any]:
    return {
        "kind": "custom",
        "dataset": "gate.health",
        "sensor_id": "edge-gate",
        "message": f"Gate policy event {kind}",
        "labels": {"health.policy_event": kind, **labels},
    }


async def _alerts() -> list[AlertRow]:
    async with session_scope() as s:
        rows = await s.execute(select(AlertRow).where(AlertRow.rule_id == "sensor.gate_policy_health"))
        return list(rows.scalars())


async def test_reports_become_alerts_without_a_source_ip(client: httpx.AsyncClient) -> None:
    token = await _create_token("edge-gate", ["ingest", "gate"])
    headers = {"X-Tokiwa-Token": token}
    events = [
        _report("rejected", **{"health.policy_rejection": "invalid"}),
        _report("outage", **{"health.policy_none_seconds": "120", "health.policy_outage_seconds": "300"}),
        _report("not-a-kind"),
    ]
    r = await client.post("/api/v1/ingest/events", json={"events": events}, headers=headers)
    assert r.status_code == 200, r.text
    by_tag = {next(t for t in a.tags if t in {"rejected", "outage"}): a for a in await _alerts()}
    assert set(by_tag) == {"rejected", "outage"}
    assert by_tag["rejected"].severity == "high"
    assert by_tag["outage"].severity == "medium"  # it enforced nothing at all for two minutes
    assert all(a.source_ip is None for a in by_tag.values())  # about a sensor: nothing may be proposed


async def test_reports_from_a_token_without_the_gate_scope_are_ignored(client: httpx.AsyncClient) -> None:
    token = await _create_token("log-agent", ["ingest"])  # no gate scope: gate.* events are marked low-trust
    r = await client.post(
        "/api/v1/ingest/events",
        json={"events": [_report("rejected"), _report("rollback")]},
        headers={"X-Tokiwa-Token": token},
    )
    assert r.status_code == 200, r.text
    assert await _alerts() == []
