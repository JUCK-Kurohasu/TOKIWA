"""Audit #40 (4): an ingest token that suddenly behaves unlike itself raises ``sensor.token_anomaly``."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from tokiwa.config import Settings
from tokiwa.respond import token_monitor as tm
from tokiwa.schemas.common import Severity


@pytest.fixture(autouse=True)
def _clean(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(settings.detection, "token_monitor_warmup_windows", 3)
    monkeypatch.setattr(settings.detection, "token_monitor_min_events", 100)
    monkeypatch.setattr(settings.detection, "token_monitor_spike_factor", 10.0)
    tm.reset()
    yield
    tm.reset()


def _window(
    settings: Settings, events: int = 20, datasets=("nginx.access",), sensors=("web01",), scopes=("ingest",)
):  # type: ignore[no-untyped-def]
    tm.record("t1", "agent-web01", scopes, events=events, datasets=set(datasets), sensor_ids=set(sensors))
    return tm.evaluate(settings)


def _warm(settings: Settings) -> None:
    for _ in range(3):
        assert _window(settings) == []


def test_nothing_is_raised_during_warmup(settings: Settings) -> None:
    assert _window(settings, events=5000, datasets=("gate.http",)) == []  # first window: nothing known yet
    assert _window(settings, events=20) == []


def test_volume_spike(settings: Settings) -> None:
    _warm(settings)
    [alert] = _window(settings, events=900)
    assert alert.details["kind"] == "volume" and alert.severity == Severity.MEDIUM
    assert alert.source_ip is None  # never a basis for a response proposal
    assert alert.fingerprint == "sensor.token_anomaly|t1|volume"
    assert _window(settings, events=90) == []  # below min_events


def test_new_framing_dataset_from_a_token_without_gate_scope_is_high(settings: Settings) -> None:
    _warm(settings)
    [alert] = _window(settings, datasets=("nginx.access", "gate.http"))
    assert alert.details["kind"] == "new_dataset" and alert.severity == Severity.HIGH
    assert alert.details["datasets"] == ["gate.http"]
    assert _window(settings, datasets=("gate.http",)) == []  # learnt: not raised every window


def test_new_dataset_from_a_gate_token_and_new_sensor_are_medium(settings: Settings) -> None:
    for _ in range(3):
        assert _window(settings, datasets=("gate.http",), scopes=("ingest", "gate")) == []
    [alert] = _window(settings, datasets=("deception.trip",), scopes=("ingest", "gate"))
    assert alert.severity == Severity.MEDIUM
    [sensor] = _window(settings, datasets=("gate.http",), sensors=("web99",), scopes=("ingest", "gate"))
    assert sensor.details == {"kind": "new_sensor", "sensor_ids": ["web99"], "known": ["web01"]}


async def test_ingest_route_feeds_the_monitor(client, settings: Settings) -> None:  # type: ignore[no-untyped-def]
    from tokiwa.cli import _create_token

    token = await _create_token("route-agent", ["ingest"])
    event = {"kind": "http", "dataset": "nginx.access", "sensor_id": "web07", "source": {"ip": "203.0.113.5"}}
    r = await client.post(
        "/api/v1/ingest/events", json={"events": [event, event]}, headers={"X-Tokiwa-Token": token}
    )
    assert r.status_code == 200, r.text
    [stats] = tm._stats.values()
    assert stats.name == "route-agent" and stats.current == 2 and stats.window_sensors == {"web07"}
