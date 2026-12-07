"""Sensor status for operators (issue #218): which sensor's clock is off, by how much, since when.

Read-only, any signed-in user. The clock numbers come from the ``sensor_clock`` enricher (in memory, per worker, empty
after a restart; see :mod:`tokiwa.enrich.sensor_clock` for what an offset can and cannot tell). The log-source numbers
(#196 / #200) come from the agent's ``agent.health`` events in the database
(:func:`tokiwa.sensors.log_source_stats.latest_log_source_stats`); a sensor that only has those is listed with an
``unknown`` clock.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Literal, cast

from fastapi import APIRouter

from tokiwa.api.deps import CurrentUser, DbSession
from tokiwa.config import get_settings
from tokiwa.enrich import sensor_clock
from tokiwa.schemas.log_sources import LogSourceStats
from tokiwa.schemas.sensors import DatasetClockStatus, SensorStatus, SensorStatusResponse
from tokiwa.sensors.log_source_stats import latest_log_source_stats
from tokiwa.util import utcnow

router = APIRouter(prefix="/api/v1/sensors", tags=["sensors"])

LOG_SOURCES_WINDOW = timedelta(hours=6)


def _sensor_status(clock: sensor_clock.SensorClock) -> SensorStatus:
    datasets = [
        DatasetClockStatus(
            dataset=d.dataset,
            offset_seconds=d.offset_seconds,
            state=cast("Literal['ok', 'ahead', 'behind']", d.state),
            since=d.since,
            alerting=d.persistent,
            events=d.events,
            clamped_events=d.clamped,
            last_clamped_at=d.last_clamped_at,
            last_clamped_lead_seconds=d.last_clamped_lead_seconds,
        )
        for d in clock.datasets
    ]
    worst = datasets[0] if datasets else None  # SensorClock.datasets is sorted worst first
    return SensorStatus(
        sensor_id=clock.sensor_id,
        last_seen=clock.last_seen,
        clock_state=worst.state if worst else "unknown",
        clock_offset_seconds=worst.offset_seconds if worst else None,
        clock_alerting=any(d.alerting for d in datasets),
        datasets=datasets,
    )


@router.get("/status", response_model=SensorStatusResponse)
async def sensors_status(_: CurrentUser, session: DbSession) -> SensorStatusResponse:
    cfg = get_settings().detection
    now = utcnow()
    sensors = [_sensor_status(c) for c in sensor_clock.snapshot(now=now, cfg=cfg)]
    by_sensor: dict[str, list[LogSourceStats]] = defaultdict(list)
    for stat in await latest_log_source_stats(session, within=LOG_SOURCES_WINDOW, now=now):
        by_sensor[stat.sensor_id or stat.host or "unknown"].append(stat)
    for status in sensors:
        status.log_sources = by_sensor.pop(status.sensor_id, [])
    for sensor_id, stats in by_sensor.items():  # reported log sources, but no event in the clock window
        sensors.append(
            SensorStatus(sensor_id=sensor_id, last_seen=max(s.reported_at for s in stats), log_sources=stats)
        )
    # Sensors that are off first, then by id.
    sensors.sort(key=lambda s: (s.clock_state in ("ok", "unknown"), s.sensor_id))
    return SensorStatusResponse(
        generated_at=now,
        observing_since=sensor_clock.observing_since(),
        threshold_seconds=cfg.max_future_skew_seconds,
        window_seconds=cfg.sensor_clock_window_seconds,
        alert_after_seconds=cfg.sensor_clock_alert_after_seconds,
        log_sources_window_seconds=LOG_SOURCES_WINDOW.total_seconds(),
        sensors=sensors,
    )
