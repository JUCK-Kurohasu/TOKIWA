"""Server side of the agent's per-log-source reports (audit #196 / #200): the newest numbers per sensor and source.

The agent sends ``agent.health`` events with ``health.type`` = ``stats`` (every ``agent.log_stats_seconds``) and
``startup`` (once per start). They are stored like any event, so there is no table to migrate: this reads the
recent ones through the indexed ``dataset`` / ``timestamp`` columns and keeps the newest per (sensor, source) in
Python (labels are not indexed, and JSON-path SQL differs between SQLite and PostgreSQL). Values come from the
sensor and are coerced defensively.

The sensor status API (``api/routes/sensor_status.py``, another module) calls :func:`latest_log_source_stats`.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokiwa.db.models.telemetry import EventRow
from tokiwa.schemas.log_sources import LogSourceStartup, LogSourceStats
from tokiwa.util import ensure_utc, utcnow

HEALTH_DATASET = "agent.health"
DEFAULT_WINDOW = timedelta(hours=6)
DEFAULT_LIMIT = 5000


def _int(value: object, default: int = 0) -> int:
    try:
        return max(0, int(str(value)))
    except (TypeError, ValueError):
        return default


async def latest_log_source_stats(
    session: AsyncSession,
    *,
    sensor_id: str | None = None,
    within: timedelta = DEFAULT_WINDOW,
    limit: int = DEFAULT_LIMIT,
    now: datetime | None = None,
) -> list[LogSourceStats]:
    """Newest stats per (sensor, log source) reported within ``within``, sorted by sensor, then source.

    ``startup`` is filled from the newest startup report of the same source (looked up in the same window; a
    sensor that has not restarted for longer than ``within`` shows none). A source whose agent stopped reporting
    is still listed while its last report is inside the window: compare ``reported_at`` with the clock to judge
    freshness. ``limit`` bounds the rows read (newest first)."""
    since = (now or utcnow()) - within
    stmt = (
        select(EventRow)
        .where(EventRow.dataset == HEALTH_DATASET, EventRow.timestamp >= since)
        .order_by(EventRow.timestamp.desc())
        .limit(limit)
    )
    if sensor_id is not None:
        stmt = stmt.where(EventRow.sensor_id == sensor_id)
    rows = (await session.execute(stmt)).scalars().all()

    stats: dict[tuple[str, str], LogSourceStats] = {}
    startups: dict[tuple[str, str], LogSourceStartup] = {}
    for row in rows:  # newest first: the first one seen per key wins
        data = row.data if isinstance(row.data, dict) else {}
        labels = data.get("labels")
        if not isinstance(labels, dict):
            continue
        kind = labels.get("health.type")
        source = str(labels.get("health.source") or "")[:512]
        if kind not in ("stats", "startup") or not source:
            continue
        key = (row.sensor_id or "", source)
        at = ensure_utc(row.timestamp)
        if kind == "stats" and key not in stats:
            host = data.get("host")
            stats[key] = LogSourceStats(
                sensor_id=row.sensor_id,
                host=row.host_name or (host.get("name") if isinstance(host, dict) else None),
                source=source,
                parser=str(labels.get("health.parser") or "")[:64],
                reported_at=at,
                window_seconds=_int(labels.get("health.window_seconds")),
                lines=_int(labels.get("health.lines")),
                lines_window=_int(labels.get("health.lines_window")),
                errors=_int(labels.get("health.errors_total")),
                unparsed=_int(labels.get("health.unparsed_total")),
                bad_time=_int(labels.get("health.bad_time_total")),
                dropped_bytes=_int(labels.get("health.dropped_bytes_total")),
                lag_bytes=_int(labels.get("health.lag_bytes")),
                size_bytes=_int(labels.get("health.size_bytes")),
                rotations=_int(labels.get("health.rotations")),
                truncations=_int(labels.get("health.truncations")),
            )
        elif kind == "startup" and key not in startups:
            known = labels.get("health.missed_known") == "true"
            rotated = labels.get("health.rotated_path")
            startups[key] = LogSourceStartup(
                reported_at=at,
                state=str(labels.get("health.resume_state") or "")[:16],
                unread_bytes=_int(labels.get("health.unread_bytes")),
                skipped_bytes=_int(labels.get("health.skipped_bytes")),
                missed_bytes=_int(labels.get("health.missed_bytes")) if known else None,
                rotated_path=str(rotated)[:512] if rotated else None,
                rotated_unread_bytes=(_int(labels.get("health.rotated_unread_bytes")) if rotated else None),
            )
    for key, item in stats.items():
        item.startup = startups.get(key)
    return sorted(stats.values(), key=lambda s: (s.sensor_id or "", s.source))
