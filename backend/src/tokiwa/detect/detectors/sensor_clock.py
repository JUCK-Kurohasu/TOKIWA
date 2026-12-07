"""``sensor.clock_skew``: a sensor whose clock stays off by more than ``detection.max_future_skew_seconds`` (#218).

A clock that runs ahead gets its events' timestamps replaced at ingest (tag ``clock_skew``), which breaks ordering
and session tracking for that sensor's telemetry; a clock that runs behind (or a delivery that is late) delays or
misplaces detections and correlation. The estimate comes from the ``sensor_clock`` enricher
(``tokiwa.enrich.sensor_clock``; read its docstring for what the numbers can and cannot say). The alert opens when the
offset has been beyond the threshold for ``detection.sensor_clock_alert_after_seconds`` of server time, at most one
per sensor and direction:

* ``ahead`` (medium, confidence 0.8): certain, events are being clamped;
* ``behind`` (low, confidence 0.3, ``detection.sensor_clock_alert_behind``): the clock may be slow *or* the sensor
  is delivering late (backlog replay, flow records stamped with the connection start); the text says so.

Like ``sensor.health`` this is about the sensor: no source IP, no response is ever proposed from it. It runs on
every event of the sensor (a dict lookup) so it needs no timer; a sensor that sends nothing has no estimate.
"""

from __future__ import annotations

from tokiwa.config import DetectionSettings
from tokiwa.detect.base import Detector, register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.enrich import sensor_clock
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event
from tokiwa.util import short_hash, utcnow

_DATASETS_SHOWN = 8


def _duration(seconds: float) -> str:
    s = int(abs(seconds))
    if s % 3600 == 0 and s >= 3600:
        return f"{s // 3600} h"
    if s >= 120:
        return f"{s // 60} min"
    return f"{s} s"


def _timezone_hint(seconds: float) -> str:
    """A whole number of hours (within a minute) is far more often a time-zone setting than drift."""
    s = abs(seconds)
    hours = round(s / 3600)
    if hours >= 1 and abs(s - hours * 3600) <= 60:
        return (
            f" The offset is about {hours} h: this usually means a time zone or UTC setting "
            "(e.g. agent.log_timezone for a log without an offset), not a drifting clock."
        )
    return ""


@register_detector
class SensorClockSkewDetector(Detector):
    id = "sensor.clock_skew"
    name = "Sensor clock offset"
    description = "A sensor's event times stay ahead of (or behind) the server clock by more than the allowed skew (#218)."
    category = AlertCategory.ANOMALY
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        cfg = ctx.settings.detection
        if not cfg.sensor_clock_alert_enabled or not event.sensor_id:
            return []
        rows = [r for r in sensor_clock.sensor_clock(event.sensor_id, now=utcnow(), cfg=cfg) if r.persistent]
        drafts: list[AlertDraft] = []
        for direction in ("ahead", "behind"):
            if direction == "behind" and not cfg.sensor_clock_alert_behind:
                continue
            worst = [r for r in rows if r.state == direction]
            if worst:
                drafts.append(self._draft(event, direction, worst, cfg))
        return drafts

    def _draft(
        self, event: Event, direction: str, rows: list[sensor_clock.DatasetClock], cfg: DetectionSettings
    ) -> AlertDraft:
        sensor = event.sensor_id or "?"
        rows = sorted(rows, key=lambda r: -abs(r.offset_seconds))
        top = rows[0]
        ahead = direction == "ahead"
        threshold = cfg.max_future_skew_seconds
        clamped = sum(r.clamped for r in rows)
        if ahead:
            title = f"Clock of sensor {sensor} is ahead by at least {_duration(top.offset_seconds)}"
            description = (
                f"Events from {sensor} ({top.dataset}) are dated at least {_duration(top.offset_seconds)} after the "
                f"time they reached the server, beyond the allowed {_duration(threshold)}, for more than "
                f"{_duration(cfg.sensor_clock_alert_after_seconds)}. Timestamps more than {_duration(threshold)} ahead "
                f"are replaced with the receive time (tag clock_skew; {clamped} so far in this process), so ordering "
                "and session tracking for this sensor are unreliable. The value is a lower bound (clock offset minus "
                "transit delay)." + _timezone_hint(top.offset_seconds)
            )
        else:
            title = f"Events from sensor {sensor} arrive at least {_duration(top.offset_seconds)} late"
            description = (
                f"Events from {sensor} ({top.dataset}) are dated at least {_duration(top.offset_seconds)} before the "
                f"time they reached the server, even the newest one in the last {_duration(cfg.sensor_clock_window_seconds)}, "
                f"for more than {_duration(cfg.sensor_clock_alert_after_seconds)}. Either the sensor's clock is behind or "
                "its delivery is late (an agent catching up after an outage, a log read from its beginning, flow "
                "records dated by their start); the server cannot tell which."
                + _timezone_hint(top.offset_seconds)
            )
        return self.draft(
            None,  # no event: the alert must not inherit the triggering client's source IP
            title=title[:300],
            description=description,
            severity=Severity.MEDIUM if ahead else Severity.LOW,
            confidence=0.8 if ahead else 0.3,
            evidence=[event.id],
            entities={"sensor_id": sensor[:128]},
            tags=["sensor", "clock", direction],
            fingerprint=f"{self.id}|{direction}|{short_hash(sensor, 32)}",
            details={
                "direction": direction,
                "threshold_seconds": threshold,
                "alert_after_seconds": cfg.sensor_clock_alert_after_seconds,
                "window_seconds": cfg.sensor_clock_window_seconds,
                "offset_seconds": top.offset_seconds,
                "since": top.since.isoformat() if top.since else None,
                "datasets": [
                    {"dataset": r.dataset, "offset_seconds": r.offset_seconds} for r in rows[:_DATASETS_SHOWN]
                ],
            },
        )
