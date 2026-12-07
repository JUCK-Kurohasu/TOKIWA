"""Latest per-log-source numbers an agent reported in its ``agent.health`` events (audit #196 / #200).

Read by :func:`tokiwa.sensors.log_source_stats.latest_log_source_stats`; the sensor status API (another module)
serves them to the UI. New file on purpose: ``schemas/`` models of other modules are not changed.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class LogSourceStartup(BaseModel):
    """What the agent found unread when it last (re)started (``health.type=startup``)."""

    reported_at: datetime
    state: str  # new | same | rotated | truncated | missing
    unread_bytes: int = 0
    skipped_bytes: int = 0
    missed_bytes: int | None = (
        None  # None = could not be told; otherwise a lower bound of bytes that were lost
    )
    rotated_path: str | None = None
    rotated_unread_bytes: int | None = None


class LogSourceStats(BaseModel):
    """One log source of one sensor, from its newest ``health.type=stats`` event."""

    sensor_id: str | None = None
    host: str | None = None
    source: str  # "<parser>:<path>"
    parser: str = ""
    reported_at: datetime  # when the newest stats event was created by the agent
    window_seconds: int = 0
    lines: int = 0  # since the agent started
    lines_window: int = 0  # in the last window
    errors: int = 0  # parser exceptions
    unparsed: int = 0
    bad_time: int = 0
    dropped_bytes: int = 0  # lost to copytruncate before they were read
    lag_bytes: int = 0  # file size minus read position
    size_bytes: int = 0
    rotations: int = 0
    truncations: int = 0
    startup: LogSourceStartup | None = Field(
        default=None, description="from the newest startup event, if any"
    )
