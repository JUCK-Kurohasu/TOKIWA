"""``GET /api/v1/sensors/status`` carries the agent's log-source numbers (#196 / #200) next to the clock (#218).

Integration of two lanes: the clock state is in memory (only sensors whose events this process received), the
log-source numbers come from ``agent.health`` events in the database. A sensor known only from the database is still
listed, with an ``unknown`` clock.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import httpx
import pytest

from tokiwa.db.session import session_scope
from tokiwa.enrich import sensor_clock
from tokiwa.pipeline.store import event_to_row
from tokiwa.schemas.events import Event
from tokiwa.util import utcnow


@pytest.fixture(autouse=True)
def _fresh_clock() -> Iterator[None]:
    sensor_clock.reset()
    yield
    sensor_clock.reset()


def _stats_labels(source: str, lag: int) -> dict[str, str]:
    return {
        "health.type": "stats",
        "health.source": source,
        "health.parser": "nginx",
        "health.lag_bytes": str(lag),
        "health.lines": "3",
    }


async def test_status_lists_log_sources_per_sensor(
    client: httpx.AsyncClient, admin_headers: dict[str, str], ingest_headers: dict[str, str], db: Any
) -> None:
    now = utcnow()
    # web-live: its health report arrives through ingest, so the clock tracker sees it too.
    r = await client.post(
        "/api/v1/ingest/events",
        json={
            "events": [
                {
                    "kind": "custom",
                    "dataset": "agent.health",
                    "sensor_id": "web-live",
                    "timestamp": (now - timedelta(seconds=1)).isoformat(),
                    "labels": _stats_labels("nginx:/var/log/nginx/access.log", 42),
                }
            ]
        },
        headers=ingest_headers,
    )
    assert r.status_code == 200, r.text
    # web-db: only in the database (e.g. reported before this process started).
    async with session_scope() as s:
        s.add(
            event_to_row(
                Event(
                    timestamp=now - timedelta(minutes=30),
                    kind="custom",  # type: ignore[arg-type]
                    dataset="agent.health",
                    sensor_id="web-db",
                    labels=_stats_labels("nginx:/srv/app.log", 7),
                )
            )
        )

    r = await client.get("/api/v1/sensors/status", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["log_sources_window_seconds"] == 6 * 3600
    by_id = {s["sensor_id"]: s for s in body["sensors"]}

    live = by_id["web-live"]
    assert live["clock_state"] == "ok"
    assert [(x["source"], x["lag_bytes"]) for x in live["log_sources"]] == [
        ("nginx:/var/log/nginx/access.log", 42)
    ]

    only_db = by_id["web-db"]
    assert only_db["clock_state"] == "unknown" and only_db["datasets"] == []
    assert [(x["source"], x["lag_bytes"], x["lines"]) for x in only_db["log_sources"]] == [
        ("nginx:/srv/app.log", 7, 3)
    ]


async def test_status_requires_login(client: httpx.AsyncClient, db: Any) -> None:
    assert (await client.get("/api/v1/sensors/status")).status_code == 401
