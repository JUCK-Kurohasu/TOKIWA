"""``GET /api/v1/sensors/status``: what the server knows about each sensor (issue #218).

Today that is the clock offset (``tokiwa.enrich.sensor_clock``). New per-sensor facts (log-source statistics from the
agent's health reports, ...) are added as fields with defaults so existing clients keep working.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from tokiwa.schemas.log_sources import LogSourceStats

ClockState = Literal["ok", "ahead", "behind", "unknown"]


class DatasetClockStatus(BaseModel):
    dataset: str
    # Largest (event time - receive time) in the window: > 0 the clock is ahead by at least that much (certain);
    # < 0 the clock is behind OR delivery is late by at least that much (not distinguishable).
    offset_seconds: float
    state: Literal["ok", "ahead", "behind"]
    since: datetime | None = None  # first beyond the threshold (server clock); None when ok
    alerting: bool = False  # beyond the threshold for at least ``alert_after_seconds``
    events: int = 0
    clamped_events: int = 0  # timestamps ingest replaced with the receive time (this process)
    last_clamped_at: datetime | None = None
    last_clamped_lead_seconds: float | None = None


class SensorStatus(BaseModel):
    sensor_id: str
    last_seen: datetime
    clock_state: ClockState = "unknown"  # the worst dataset; "unknown" = nothing inside the window
    clock_offset_seconds: float | None = None  # that dataset's offset
    clock_alerting: bool = False
    datasets: list[DatasetClockStatus] = Field(default_factory=list)
    # Newest per-log-source numbers from the agent's ``agent.health`` reports (#196 / #200), from the database, so
    # unlike the clock they survive a restart. Only sources that reported within ``log_sources_window_seconds``.
    log_sources: list[LogSourceStats] = Field(default_factory=list)


class SensorStatusResponse(BaseModel):
    generated_at: datetime
    # The state is in memory, per worker: it covers events received since this time (process start).
    observing_since: datetime
    threshold_seconds: float  # detection.max_future_skew_seconds
    window_seconds: float  # detection.sensor_clock_window_seconds
    alert_after_seconds: float  # detection.sensor_clock_alert_after_seconds
    log_sources_window_seconds: float = 0.0  # how far back log-source reports are looked for
    sensors: list[SensorStatus] = Field(default_factory=list)
