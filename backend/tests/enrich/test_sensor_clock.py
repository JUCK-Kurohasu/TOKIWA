"""Issue #218: per-sensor clock offset (tracker + enricher), the status API and the ``sensor.clock_skew`` detector."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta

import httpx
import pytest

from tokiwa.config import Settings
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.detectors.sensor_clock import SensorClockSkewDetector
from tokiwa.enrich import sensor_clock
from tokiwa.enrich.sensor_clock import (
    SensorClockEnricher,
    event_offset,
    observe,
    snapshot,
)
from tokiwa.enrich.sensor_clock import (
    sensor_clock as clock_of,
)
from tokiwa.schemas.events import Endpoint, Event, EventKind
from tokiwa.util import utcnow


@pytest.fixture(autouse=True)
def _fresh_state() -> Iterator[None]:
    sensor_clock.reset()
    yield
    sensor_clock.reset()


def _by_dataset(sensor: str, now: datetime, settings: Settings) -> dict[str, sensor_clock.DatasetClock]:
    return {d.dataset: d for d in clock_of(sensor, now=now, cfg=settings.detection)}


def test_ahead_becomes_persistent_after_the_alert_time(settings: Settings) -> None:
    cfg = settings.detection  # threshold 120 s, alert after 300 s, window 600 s
    t0 = utcnow()
    for i in range(6):
        observe("web-1", "nginx.access", 400.0, received=t0 + timedelta(seconds=60 * i), cfg=cfg)
    early = _by_dataset("web-1", t0 + timedelta(seconds=200), settings)["nginx.access"]
    assert early.state == "ahead" and early.offset_seconds == 400.0 and not early.persistent
    late = _by_dataset("web-1", t0 + timedelta(seconds=320), settings)["nginx.access"]
    assert late.persistent and late.since == t0


def test_within_the_threshold_is_ok_and_recovery_clears_the_state(settings: Settings) -> None:
    cfg = settings.detection
    t0 = utcnow()
    observe("s", "d", 100.0, received=t0, cfg=cfg)  # ahead, but within 120 s
    assert _by_dataset("s", t0, settings)["d"].state == "ok"
    observe("s", "d", 500.0, received=t0 + timedelta(seconds=10), cfg=cfg)
    assert _by_dataset("s", t0 + timedelta(seconds=10), settings)["d"].state == "ahead"
    # the clock is fixed: the estimate is the window maximum, so it falls back once the bad samples left the window
    observe("s", "d", 1.0, received=t0 + timedelta(seconds=700), cfg=cfg)
    fixed = _by_dataset("s", t0 + timedelta(seconds=700), settings)["d"]
    assert fixed.state == "ok" and fixed.since is None and fixed.offset_seconds == 1.0


def test_behind_is_the_minimum_lag_and_one_fresh_event_clears_it(settings: Settings) -> None:
    cfg = settings.detection
    t0 = utcnow()
    for i in range(3):  # replaying a backlog: every event is 15 minutes old
        observe("s", "d", -900.0 - i, received=t0 + timedelta(seconds=30 * i), cfg=cfg)
    row = _by_dataset("s", t0 + timedelta(seconds=60), settings)["d"]
    assert row.state == "behind" and row.offset_seconds == -900.0  # the smallest lag
    observe("s", "d", -2.0, received=t0 + timedelta(seconds=90), cfg=cfg)
    assert _by_dataset("s", t0 + timedelta(seconds=90), settings)["d"].state == "ok"


def test_datasets_are_tracked_separately_and_the_worst_one_leads(settings: Settings) -> None:
    cfg = settings.detection
    t0 = utcnow()
    observe("s", "nginx.access", -3.0, received=t0, cfg=cfg)
    observe("s", "zeek.conn", 3600.0, received=t0, cfg=cfg)  # one mis-set log source
    observe("s", "nginx.access", -2.0, received=t0 + timedelta(seconds=5), cfg=cfg)
    (sensor,) = snapshot(now=t0 + timedelta(seconds=5), cfg=cfg)
    assert [d.dataset for d in sensor.datasets] == ["zeek.conn", "nginx.access"]
    assert [d.state for d in sensor.datasets] == ["ahead", "ok"]  # the good dataset does not hide the bad one


def test_tracking_is_bounded(settings: Settings) -> None:
    cfg = settings.detection
    t0 = utcnow()
    for i in range(sensor_clock.MAX_SENSORS + 50):
        observe(f"forged-{i}", "d", 0.0, received=t0 + timedelta(seconds=i), cfg=cfg)
    assert len(snapshot(now=t0 + timedelta(seconds=2000), cfg=cfg)) == sensor_clock.MAX_SENSORS
    for i in range(sensor_clock.MAX_DATASETS_PER_SENSOR + 10):
        observe("one", f"ds-{i}", 0.0, received=t0, cfg=cfg)
    names = {d.dataset for d in clock_of("one", now=t0, cfg=cfg)}
    assert len(names) == sensor_clock.MAX_DATASETS_PER_SENSOR + 1 and sensor_clock.OVERFLOW_DATASET in names
    observe("x" * 500, "d" * 500, 0.0, received=t0, cfg=cfg)
    assert any(len(s.sensor_id) == 128 for s in snapshot(now=t0, cfg=cfg))


def test_event_offset_reads_the_original_timestamp_of_a_clamped_event() -> None:
    received = utcnow()
    e = Event(timestamp=received, kind=EventKind.CUSTOM, dataset="x", sensor_id="s")
    assert event_offset(e, received) == (0.0, None)
    e.labels["ingest.original_timestamp"] = (received + timedelta(hours=1)).isoformat()
    assert event_offset(e, received) == (3600.0, 3600.0)
    e.labels["ingest.original_timestamp"] = "garbage"
    assert event_offset(e, received)[1] is None  # never raises


async def test_enricher_uses_ingested_at_and_the_pre_clamp_time(settings: Settings) -> None:
    now = utcnow()

    def ev(sensor: str, ts: datetime, **labels: str) -> Event:
        e = Event(timestamp=ts, kind=EventKind.CUSTOM, dataset="d", sensor_id=sensor, labels=labels)
        e.ingested_at = now
        return e

    await SensorClockEnricher().enrich(
        [
            ev("late", now - timedelta(seconds=30)),
            ev("late", now - timedelta(seconds=10)),
            ev("fast", now, **{"ingest.original_timestamp": (now + timedelta(hours=2)).isoformat()}),
            Event(timestamp=now, kind=EventKind.CUSTOM, dataset="d"),  # no sensor id: skipped
        ]
    )
    cfg = settings.detection
    late, fast = _by_dataset("late", now, settings)["d"], _by_dataset("fast", now, settings)["d"]
    assert late.offset_seconds == -10.0 and late.state == "ok" and late.events == 2  # the batch maximum
    assert fast.offset_seconds == 7200.0 and fast.state == "ahead" and fast.clamped == 1
    assert fast.last_clamped_lead_seconds == 7200.0
    assert {s.sensor_id for s in snapshot(now=now, cfg=cfg)} == {"late", "fast"}


# -- API ------------------------------------------------------------------------------------------------------


async def test_status_api_shows_the_sensor_with_a_fast_clock(
    client: httpx.AsyncClient, admin_headers: dict[str, str], ingest_headers: dict[str, str]
) -> None:
    now = utcnow()
    events = [
        {
            "kind": "custom",
            "dataset": "nginx.access",
            "sensor_id": sid,
            "timestamp": ts.isoformat(),
            "source": {"ip": "198.51.100.7"},
        }
        for sid, ts in (("web-fast", now + timedelta(hours=1)), ("web-ok", now - timedelta(seconds=2)))
    ]
    r = await client.post("/api/v1/ingest/events", json={"events": events}, headers=ingest_headers)
    assert r.status_code == 200, r.text

    assert (await client.get("/api/v1/sensors/status")).status_code == 401
    r = await client.get("/api/v1/sensors/status", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["threshold_seconds"] == 120.0 and body["alert_after_seconds"] == 300.0
    by_id = {s["sensor_id"]: s for s in body["sensors"]}
    fast = by_id["web-fast"]
    assert fast["clock_state"] == "ahead" and 3500 < fast["clock_offset_seconds"] < 3700
    assert fast["clock_alerting"] is False  # just started: not beyond the threshold for long enough yet
    assert fast["datasets"][0]["clamped_events"] == 1  # ingest replaced the timestamp
    assert by_id["web-ok"]["clock_state"] == "ok"
    assert body["sensors"][0]["sensor_id"] == "web-fast"  # sensors that are off come first


# -- detector -------------------------------------------------------------------------------------------------


def _trigger(sensor: str) -> Event:
    return Event(
        kind=EventKind.HTTP,
        dataset="nginx.access",
        sensor_id=sensor,
        source=Endpoint(ip="203.0.113.99"),  # an unrelated client: must not become the alert's source
    )


async def test_alert_after_the_offset_persists_without_a_source_ip(settings: Settings) -> None:
    cfg, det = settings.detection, SensorClockSkewDetector()
    now = utcnow()
    observe("web-1", "nginx.access", 3600.0, received=now - timedelta(seconds=100), cfg=cfg)
    assert await det.process(_trigger("web-1"), DetectionContext(settings)) == []  # not long enough yet

    observe("web-2", "nginx.access", 3600.0, received=now - timedelta(seconds=400), cfg=cfg)
    observe("web-2", "nginx.access", 3601.0, received=now - timedelta(seconds=5), cfg=cfg)
    (d,) = await det.process(_trigger("web-2"), DetectionContext(settings))
    assert d.rule_id == "sensor.clock_skew" and d.severity == "medium"
    assert d.source_ip is None and d.entities == {"sensor_id": "web-2"}  # never a response target
    assert "203.0.113.99" not in d.title + d.description
    assert "time zone" in d.description  # exactly one hour
    assert d.details["offset_seconds"] == 3601.0 and d.details["direction"] == "ahead"
    assert d.fingerprint and "web-2" not in d.fingerprint
    assert await det.process(_trigger("unknown-sensor"), DetectionContext(settings)) == []


async def test_behind_is_a_low_severity_alert_that_can_be_switched_off(settings: Settings) -> None:
    cfg, det = settings.detection, SensorClockSkewDetector()
    now = utcnow()
    observe("old", "zeek.conn", -500.0, received=now - timedelta(seconds=400), cfg=cfg)
    observe("old", "zeek.conn", -450.0, received=now - timedelta(seconds=5), cfg=cfg)
    (d,) = await det.process(_trigger("old"), DetectionContext(settings))
    assert d.severity == "low" and d.confidence < 0.5 and d.details["direction"] == "behind"
    assert "late" in d.description and d.source_ip is None
    settings.detection.sensor_clock_alert_behind = False
    assert await det.process(_trigger("old"), DetectionContext(settings)) == []
    settings.detection.sensor_clock_alert_behind = True
    settings.detection.sensor_clock_alert_enabled = False
    assert await det.process(_trigger("old"), DetectionContext(settings)) == []
