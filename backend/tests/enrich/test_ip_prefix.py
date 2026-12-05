"""Audit #201: ``source.ip_prefix`` is computed by the server, never taken from the sender."""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
from sqlalchemy import select

from tokiwa.config import Settings, reset_settings_cache
from tokiwa.db.models.telemetry import EventRow
from tokiwa.db.session import session_scope
from tokiwa.enrich.base import registered_enrichers
from tokiwa.enrich.campaign import campaign_prefix
from tokiwa.enrich.ip_prefix import IpPrefixEnricher
from tokiwa.schemas.events import Endpoint, Event, EventKind


async def test_prefixes_follow_the_campaign_lengths(
    make_http_event: Callable[..., Event], settings: Settings
) -> None:
    v4, v6, mapped, bad = (
        make_http_event(ip="203.0.113.77"),
        make_http_event(ip="2001:db8:1:2:3:4:5:6"),
        make_http_event(ip="::ffff:203.0.113.77"),
        make_http_event(ip="not-an-ip"),
    )
    await IpPrefixEnricher().enrich([v4, v6, mapped, bad])
    assert v4.source and v4.source.ip_prefix == "203.0.113.0/24"
    assert v6.source and v6.source.ip_prefix == "2001:db8:1:2::/64"
    assert mapped.source and mapped.source.ip_prefix == "203.0.113.0/24"
    assert bad.source and bad.source.ip_prefix is None
    # the same function the campaign enricher groups by
    assert v6.source.ip_prefix == campaign_prefix("2001:db8:1:2:3:4:5:6", 24, 64)


async def test_lengths_come_from_the_detection_settings(
    make_http_event: Callable[..., Event], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TOKIWA_DETECTION__CAMPAIGN_PREFIX_V6", "56")
    monkeypatch.setenv("TOKIWA_DETECTION__CAMPAIGN_PREFIX_V4", "16")
    reset_settings_cache()
    a, b = make_http_event(ip="2001:db8:1:2:3::1"), make_http_event(ip="198.51.100.9")
    await IpPrefixEnricher().enrich([a, b])
    assert a.source and a.source.ip_prefix == "2001:db8:1::/56"
    assert b.source and b.source.ip_prefix == "198.51.0.0/16"


async def test_a_value_sent_by_the_sensor_is_discarded(
    make_http_event: Callable[..., Event], settings: Settings
) -> None:
    forged = make_http_event(ip="203.0.113.5")
    assert forged.source and forged.destination
    forged.source.ip_prefix = "192.0.2.0/24"  # a token claiming the traffic came from somebody else's network
    forged.destination.ip_prefix = "10.0.0.0/8"
    no_source = Event(
        kind=EventKind.CUSTOM, dataset="x.y", destination=Endpoint(ip="10.0.0.5", ip_prefix="10.0.0.0/8")
    )
    await IpPrefixEnricher().enrich([forged, no_source])
    assert forged.source.ip_prefix == "203.0.113.0/24"
    assert forged.destination.ip_prefix is None
    assert no_source.destination and no_source.destination.ip_prefix is None
    assert no_source.source is None


def test_the_enricher_is_registered_before_the_campaign_enricher() -> None:
    order = [c.id for c in registered_enrichers()]
    assert "ip_prefix" in order and order.index("ip_prefix") < order.index("campaign")


@pytest.mark.usefixtures("db")
async def test_the_prefix_is_stored_and_a_forged_one_is_not(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], make_http_event: Callable[..., Event]
) -> None:
    ev = make_http_event("/x", ip="2001:db8:55:1::9").model_dump(mode="json")
    ev["source"]["ip_prefix"] = "2001:db8:dead::/64"
    r = await client.post("/api/v1/ingest/events", json={"events": [ev]}, headers=ingest_headers)
    assert r.status_code == 200, r.text
    async with session_scope() as s:
        row = (await s.execute(select(EventRow))).scalars().one()
    assert row.data["source"]["ip_prefix"] == "2001:db8:55:1::/64"  # in the stored event JSON; no new column
