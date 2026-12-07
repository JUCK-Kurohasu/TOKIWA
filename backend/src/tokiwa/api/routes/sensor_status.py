"""Sensor status for operators (issue #218): which sensor's clock is off, by how much, since when.

Read-only, any signed-in user. The numbers come from the ``sensor_clock`` enricher (in memory, per worker, empty after a
restart; see :mod:`tokiwa.enrich.sensor_clock` for what an offset can and cannot tell). Per-sensor facts from other
sources (log-source statistics reported by the agent) are meant to be added to :func:`_sensor_status` as new fields of
:class:`~tokiwa.schemas.sensors.SensorStatus`.
"""

from __future__ import annotations

from typing import Literal, cast

from fastapi import APIRouter

from tokiwa.api.deps import CurrentUser
from tokiwa.config import get_settings
from tokiwa.enrich import sensor_clock
from tokiwa.schemas.sensors import DatasetClockStatus, SensorStatus, SensorStatusResponse
from tokiwa.util import utcnow

router = APIRouter(prefix="/api/v1/sensors", tags=["sensors"])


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
async def sensors_status(_: CurrentUser) -> SensorStatusResponse:
    cfg = get_settings().detection
    now = utcnow()
    sensors = [_sensor_status(c) for c in sensor_clock.snapshot(now=now, cfg=cfg)]
    # Sensors that are off first, then by id.
    sensors.sort(key=lambda s: (s.clock_state in ("ok", "unknown"), s.sensor_id))
    return SensorStatusResponse(
        generated_at=now,
        observing_since=sensor_clock.observing_since(),
        threshold_seconds=cfg.max_future_skew_seconds,
        window_seconds=cfg.sensor_clock_window_seconds,
        alert_after_seconds=cfg.sensor_clock_alert_after_seconds,
        sensors=sensors,
    )
