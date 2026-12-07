"""Per-sensor clock offset (issue #218): which sensor's clock is off, by how much, and for how long.

Ingest already replaces a timestamp more than ``detection.max_future_skew_seconds`` ahead of the server clock with the
receive time (tag ``clock_skew``, audit #19) but nobody could see *which* sensor does it. This enricher measures, per
sensor and dataset, ``event time - receive time`` and keeps the largest value seen in a window
(``detection.sensor_clock_window_seconds``). ``GET /api/v1/sensors/status`` reports it and the detector
``sensor.clock_skew`` alerts when it stays beyond the threshold.

What the number means (the limits are real, the UI and the alert text say so):

* **positive** = the sensor's clock is ahead by *at least* this much. The estimate is the clock offset minus the
  transit delay, so it can only under-state a fast clock, never invent one. Reliable.
* **negative** = the clock is behind **or** delivery is late by at least this much (the minimum lag in the window).
  A server cannot tell them apart. Backlog replay after an agent outage, a log read from its beginning, and Zeek
  ``conn`` / Suricata ``flow`` records (stamped with the connection *start* but written when it ends) look the same.
* The offset is per ``(sensor_id, dataset)`` so one mis-configured log source (e.g. a JST log read as UTC) does not
  make the sensor flap between "late" and "fine" as other datasets send; the API shows the worst one per sensor.
* Receive time is ``Event.ingested_at`` (set by the pipeline just before the enrichers run); for an event ingest has
  clamped, the pre-clamp timestamp is read back from the server-owned label ``ingest.original_timestamp``.
* ``sensor_id`` is chosen by the sender when its token is not bound to one: tracked sensors and datasets are capped,
  and a sender can only make the offsets of *its own claimed* ids look wrong.

State is in memory, per worker, empty after a restart (same as the token monitor); with several workers each one
reports what it received. Nothing here changes an event.
"""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from tokiwa.config import DetectionSettings, get_settings
from tokiwa.enrich.base import Enricher, register_enricher
from tokiwa.schemas.events import Event
from tokiwa.util import ensure_utc, utcnow

log = logging.getLogger(__name__)

LABEL_ORIGINAL_TS = "ingest.original_timestamp"  # api/routes/ingest.py (server-owned)
MAX_SENSORS = 1000
MAX_DATASETS_PER_SENSOR = 32
OVERFLOW_DATASET = "(other)"
MAX_SAMPLES = 256
_ID_MAX = 128


@dataclass
class _Series:
    samples: deque[tuple[datetime, float]] = field(default_factory=lambda: deque(maxlen=MAX_SAMPLES))
    events: int = 0
    clamped: int = 0
    last_clamped_at: datetime | None = None
    last_clamped_lead: float | None = None
    ahead_since: datetime | None = None
    behind_since: datetime | None = None


@dataclass
class _Sensor:
    last_seen: datetime
    datasets: dict[str, _Series] = field(default_factory=dict)


@dataclass(frozen=True)
class DatasetClock:
    dataset: str
    offset_seconds: float  # largest (event time - receive time) in the window
    state: str  # "ok" | "ahead" | "behind"
    since: datetime | None  # when it was first beyond the threshold (server clock), None when ok
    persistent: bool  # beyond the threshold for at least ``sensor_clock_alert_after_seconds``
    events: int
    clamped: int
    last_clamped_at: datetime | None
    last_clamped_lead_seconds: float | None


@dataclass(frozen=True)
class SensorClock:
    sensor_id: str
    last_seen: datetime
    datasets: list[DatasetClock]  # only datasets with a sample inside the window, worst first


@dataclass
class _Batch:
    offset: float
    received: datetime
    events: int = 0
    clamped: int = 0
    lead: float | None = None


_sensors: dict[str, _Sensor] = {}
_since: datetime = utcnow()


def reset() -> None:
    global _since
    _sensors.clear()
    _since = utcnow()


def observing_since() -> datetime:
    return _since


def _clip(value: str | None) -> str:
    return (value or "")[:_ID_MAX]


def event_offset(event: Event, received: datetime) -> tuple[float, float | None]:
    """``(event time - receive time, clamped lead)`` in seconds; the lead is set when ingest clamped the timestamp."""
    original = event.labels.get(LABEL_ORIGINAL_TS)
    if original:
        try:
            lead = (ensure_utc(datetime.fromisoformat(original)) - received).total_seconds()
            return lead, lead
        except ValueError:
            pass
    return (ensure_utc(event.timestamp) - received).total_seconds(), None


def observe(
    sensor_id: str,
    dataset: str,
    offset: float,
    *,
    received: datetime,
    events: int = 1,
    clamped: int = 0,
    clamped_lead: float | None = None,
    cfg: DetectionSettings | None = None,
) -> None:
    """Record the largest offset of one batch for a sensor / dataset (never raises)."""
    try:
        cfg = cfg or get_settings().detection
        sensor_id, dataset = _clip(sensor_id), _clip(dataset) or "-"
        st = _sensors.get(sensor_id)
        if st is None:
            if len(_sensors) >= MAX_SENSORS:
                oldest = min(_sensors, key=lambda k: _sensors[k].last_seen)
                del _sensors[oldest]
            st = _sensors[sensor_id] = _Sensor(last_seen=received)
        st.last_seen = max(st.last_seen, received)
        if dataset not in st.datasets and len(st.datasets) >= MAX_DATASETS_PER_SENSOR:
            dataset = OVERFLOW_DATASET
        series = st.datasets.setdefault(dataset, _Series())
        series.samples.append((received, offset))
        series.events += events
        if clamped:
            series.clamped += clamped
            series.last_clamped_at = received
            series.last_clamped_lead = clamped_lead
        _refresh(series, received, cfg)
    except Exception:
        log.exception("sensor clock tracking failed")


def _estimate(series: _Series, now: datetime, window: float) -> float | None:
    cutoff = now - timedelta(seconds=window)
    while series.samples and series.samples[0][0] < cutoff:
        series.samples.popleft()
    return max((o for _, o in series.samples), default=None)


def _refresh(series: _Series, now: datetime, cfg: DetectionSettings) -> float | None:
    est = _estimate(series, now, cfg.sensor_clock_window_seconds)
    limit = cfg.max_future_skew_seconds
    ahead = est is not None and est > limit
    behind = est is not None and est < -limit
    series.ahead_since = (series.ahead_since or now) if ahead else None
    series.behind_since = (series.behind_since or now) if behind else None
    return est


def snapshot(*, now: datetime | None = None, cfg: DetectionSettings | None = None) -> list[SensorClock]:
    """The current view of every tracked sensor (a series with no sample in the window is left out)."""
    now = now or utcnow()
    cfg = cfg or get_settings().detection
    out: list[SensorClock] = []
    for sensor_id, st in _sensors.items():
        rows = [r for r in (_dataset_clock(name, s, now, cfg) for name, s in st.datasets.items()) if r]
        rows.sort(key=lambda r: (r.state == "ok", -abs(r.offset_seconds)))
        out.append(SensorClock(sensor_id=sensor_id, last_seen=st.last_seen, datasets=rows))
    out.sort(key=lambda s: s.sensor_id)
    return out


def sensor_clock(
    sensor_id: str, *, now: datetime | None = None, cfg: DetectionSettings | None = None
) -> list[DatasetClock]:
    now = now or utcnow()
    cfg = cfg or get_settings().detection
    st = _sensors.get(_clip(sensor_id))
    if st is None:
        return []
    return [r for r in (_dataset_clock(n, s, now, cfg) for n, s in st.datasets.items()) if r]


def _dataset_clock(name: str, s: _Series, now: datetime, cfg: DetectionSettings) -> DatasetClock | None:
    est = _refresh(s, now, cfg)
    if est is None:
        return None
    state = "ahead" if s.ahead_since else "behind" if s.behind_since else "ok"
    since = s.ahead_since or s.behind_since
    persistent = since is not None and (now - since).total_seconds() >= cfg.sensor_clock_alert_after_seconds
    return DatasetClock(
        dataset=name,
        offset_seconds=round(est, 1),
        state=state,
        since=since,
        persistent=persistent,
        events=s.events,
        clamped=s.clamped,
        last_clamped_at=s.last_clamped_at,
        last_clamped_lead_seconds=round(s.last_clamped_lead, 1) if s.last_clamped_lead is not None else None,
    )


@register_enricher
class SensorClockEnricher(Enricher):
    id = "sensor_clock"
    order = (
        5  # before everything that adds events (the ports enricher, 20, derives PORT_CHANGE with server time)
    )

    def __init__(self) -> None:
        # A fresh enricher means a fresh pipeline (process start, or a test that reset the enrichers).
        reset()

    async def enrich(self, events: list[Event]) -> None:
        cfg = get_settings().detection
        now = utcnow()
        batch: dict[tuple[str, str], _Batch] = {}
        for e in events:
            if not e.sensor_id:
                continue
            received = ensure_utc(e.ingested_at) if e.ingested_at else now
            offset, lead = event_offset(e, received)
            b = batch.get((e.sensor_id, e.dataset))
            if b is None:
                b = batch[(e.sensor_id, e.dataset)] = _Batch(offset=offset, received=received)
            b.offset = max(b.offset, offset)
            b.events += 1
            if lead is not None:
                b.clamped += 1
                b.lead = lead
        for (sensor_id, dataset), b in batch.items():
            observe(
                sensor_id,
                dataset,
                b.offset,
                received=b.received,
                events=b.events,
                clamped=b.clamped,
                clamped_lead=b.lead,
                cfg=cfg,
            )
