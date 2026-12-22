"""#209 / ADR-0012 S1: GET /api/v1/stats/false-positive-rates."""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest

from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")


async def _alert(rule_id: str, status: str, *, age_days: float = 0.0) -> None:
    t = utcnow() - timedelta(days=age_days)
    async with session_scope() as s:
        s.add(
            AlertRow(
                id=new_id(),
                created_at=t,
                updated_at=t,
                first_seen=t,
                last_seen=t,
                count=1,
                fingerprint=f"{rule_id}|{new_id()}",
                rule_id=rule_id,
                detector=rule_id,
                title="t",
                description="",
                severity="high",
                confidence=0.8,
                category="exploit_attempt",
                mitre=[],
                source_ip="203.0.113.1",
                entities={},
                evidence_event_ids=[],
                tags=[],
                details={},
                status=status,
            )
        )


async def test_rates_per_rule_sorted_and_windowed(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    for st in ("false_positive", "false_positive", "resolved", "new"):
        await _alert("web.xss", st)
    for st in ("resolved", "triaged", "new", "new"):
        await _alert("web.sqli", st)
    await _alert("web.xss", "false_positive", age_days=60)  # outside the default 30-day window
    r = await client.get("/api/v1/stats/false-positive-rates", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["days"] == 30 and body["total_alerts"] == 8 and body["total_false_positive"] == 2
    xss, sqli = body["items"]
    assert (xss["rule_id"], xss["total"], xss["false_positive"], xss["resolved"], xss["rate"]) == (
        "web.xss",
        4,
        2,
        1,
        0.5,
    )
    assert xss["closed_rate"] == pytest.approx(0.6667, abs=1e-3)
    assert sqli["rule_id"] == "web.sqli" and sqli["rate"] == 0.0 and sqli["closed_rate"] == 0.0
    assert "marked" in body["note"]
    wide = (
        await client.get("/api/v1/stats/false-positive-rates?days=90&min_total=5", headers=admin_headers)
    ).json()
    assert [i["rule_id"] for i in wide["items"]] == ["web.xss"] and wide["items"][0]["total"] == 5


async def test_bounds_and_auth(client: httpx.AsyncClient, admin_headers: dict[str, str]) -> None:
    for q in ("days=0", "days=366", "limit=0", "min_total=0"):
        r = await client.get(f"/api/v1/stats/false-positive-rates?{q}", headers=admin_headers)
        assert r.status_code == 422, q
    assert (await client.get("/api/v1/stats/false-positive-rates")).status_code in (401, 403)
