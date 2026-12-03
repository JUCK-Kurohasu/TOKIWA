"""Audit #40 end to end: forged Gate events sent with an ingest-only token must not end in a response proposal.

The audit's scenario through the running app (ingest -> detect -> correlate -> triage -> respond as bus handlers):
an ordinary ingest token writes ``gate.http`` events in which an innocent address probes sensitive files. They are
marked ``ingest.trust=low``; the alerts and the incident still appear (a person can look at them), but triage's
proposals are dropped. The control sends the same events with a real Gate token and does get a proposal, so the
test can tell the difference.
"""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy import select

from tokiwa.bus import bus
from tokiwa.cli import _create_token
from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.session import session_scope

UA = "python-requests/2.31.0"
PATHS = ["/.env", "/backup.sql", "/.git/config", "/etc/passwd", "/../../etc/passwd", "/.aws/credentials"]


def _events(ip: str) -> list[dict[str, Any]]:
    return [
        {
            "kind": "http",
            "dataset": "gate.http",
            "sensor_id": "gate-prod-1",
            "source": {"ip": ip, "port": 41000 + i},
            "destination": {"ip": "10.0.0.5", "port": 443},
            "http": {
                "method": "GET",
                "path": p,
                "user_agent": UA,
                "status": 404,
                "headers": {"user-agent": UA},
            },
        }
        for i, p in enumerate(PATHS)
    ]


async def _state(ip: str) -> tuple[int, int]:
    async with session_scope() as s:
        alerts = len(list((await s.execute(select(AlertRow.id).where(AlertRow.source_ip == ip))).scalars()))
        actions = len(
            list(
                (
                    await s.execute(select(ResponseActionRow.id).where(ResponseActionRow.target == ip))
                ).scalars()
            )
        )
    return alerts, actions


async def test_forged_gate_events_do_not_frame_an_address(client: httpx.AsyncClient) -> None:
    victim, attacker = "198.51.100.40", "203.0.113.66"
    forger = await _create_token("compromised-agent", ["ingest"])  # an ordinary log shipper's token
    gate = await _create_token("edge-gate", ["ingest", "gate"])

    r = await client.post(
        "/api/v1/ingest/events", json={"events": _events(victim)}, headers={"X-Tokiwa-Token": forger}
    )
    assert r.status_code == 200, r.text
    r = await client.post(
        "/api/v1/ingest/events", json={"events": _events(attacker)}, headers={"X-Tokiwa-Token": gate}
    )
    assert r.status_code == 200, r.text
    await bus.drain()

    victim_alerts, victim_actions = await _state(victim)
    attacker_alerts, attacker_actions = await _state(attacker)
    assert (
        attacker_alerts > 0 and attacker_actions > 0
    )  # control: the same evidence from the Gate is acted on
    assert victim_alerts > 0  # still visible to a person
    assert victim_actions == 0  # but nothing is proposed against the framed address
    async with session_scope() as s:
        dropped = list(
            (
                await s.execute(
                    select(AuditRow).where(AuditRow.action == "response.propose_dropped_low_trust")
                )
            ).scalars()
        )
    assert dropped and all(a.target == victim for a in dropped)
