"""Per-token ingest monitor (audit #40 (4)): notice an ingest token that starts behaving unlike itself.

An ingest token can write events with any source IP (that is what log shippers do), so a stolen token is a way to
frame an innocent address. Token bindings (``allowed_sensor_ids`` / ``allowed_datasets`` / ``allowed_cidrs``) stop
it where they are set; this monitor covers the tokens without a binding, and changes within one. Per token it keeps,
in memory:

* the events per window (``detection.token_monitor_window_seconds``) and an exponential average of them;
* the datasets and sensor ids it has sent.

After ``detection.token_monitor_warmup_windows`` windows a token is "established" and the job raises
``sensor.token_anomaly`` (no source IP, so no response is ever proposed from it) when, in one window:

* ``volume`` — it sent at least ``token_monitor_min_events`` and ``token_monitor_spike_factor`` times its average
  (medium). An agent catching up a backlog after an outage looks the same: check the agent before acting.
* ``new_dataset`` — a dataset it never sent before. High when it is ``gate.*`` / ``deception.*`` from a token without
  the gate scope (events that can frame an address and are already marked ``ingest.trust=low``), else medium.
* ``new_sensor`` — a sensor id it never sent before (medium; a binding with ``allowed_sensor_ids`` prevents it).

State is per worker and starts empty after a restart (the warmup starts again). Alerts dedupe per token and kind.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field

from tokiwa.config import Settings, get_settings
from tokiwa.runtime import periodic
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity

log = logging.getLogger(__name__)

RULE_ID = "sensor.token_anomaly"
EWMA_ALPHA = 0.2
FRAMING_PREFIXES = ("gate.", "deception.")
MAX_TRACKED_TOKENS = 1000
MAX_KEYS_PER_TOKEN = 256


@dataclass
class _TokenStats:
    name: str
    gate_scope: bool
    windows: int = 0
    average: float | None = None
    current: int = 0
    datasets: set[str] = field(default_factory=set)
    sensors: set[str] = field(default_factory=set)
    window_datasets: set[str] = field(default_factory=set)
    window_sensors: set[str] = field(default_factory=set)


_stats: dict[str, _TokenStats] = {}


def reset() -> None:
    _stats.clear()


def record(
    token_id: str,
    token_name: str,
    scopes: Iterable[str],
    *,
    events: int,
    datasets: Iterable[str],
    sensor_ids: Iterable[str | None],
) -> None:
    """Count one accepted ingest batch (called by the ingest route; never raises)."""
    try:
        st = _stats.get(token_id)
        if st is None:
            if len(_stats) >= MAX_TRACKED_TOKENS:
                return
            st = _stats[token_id] = _TokenStats(name=token_name, gate_scope="gate" in set(scopes))
        st.name = token_name
        st.current += events
        for d in datasets:
            if len(st.window_datasets) < MAX_KEYS_PER_TOKEN:
                st.window_datasets.add(d[:64])
        for s in sensor_ids:
            if s and len(st.window_sensors) < MAX_KEYS_PER_TOKEN:
                st.window_sensors.add(s[:128])
    except Exception:  # monitoring must never fail an ingest
        log.exception("token monitor: record failed")


def _draft(
    token_id: str, st: _TokenStats, kind: str, severity: Severity, title: str, details: dict
) -> AlertDraft:
    return AlertDraft(
        rule_id=RULE_ID,
        title=title,
        description=(
            "An ingest token behaves unlike its own history. A stolen or misused token can write events with any "
            "source IP (framing an innocent address). Check the sensor that holds this token; bind the token with "
            "allowed_sensor_ids / allowed_datasets / allowed_cidrs, or rotate it."
        ),
        severity=severity,
        confidence=0.6,
        category=AlertCategory.ANOMALY,
        entities={"token": st.name[:128], "token_id": token_id[:64]},
        tags=["sensor", "token", "provenance"],
        fingerprint=f"{RULE_ID}|{token_id}|{kind}",
        details={"kind": kind, **details},
    )


def evaluate(settings: Settings | None = None) -> list[AlertDraft]:
    """Close the current window for every token and return the alerts it warrants."""
    det = (settings or get_settings()).detection
    drafts: list[AlertDraft] = []
    for token_id, st in list(_stats.items()):
        established = st.windows >= det.token_monitor_warmup_windows
        if established:
            avg = st.average or 0.0
            if (
                st.current >= det.token_monitor_min_events
                and st.current >= det.token_monitor_spike_factor * max(avg, 1.0)
            ):
                drafts.append(
                    _draft(
                        token_id,
                        st,
                        "volume",
                        Severity.MEDIUM,
                        f"Ingest token '{st.name}' sent {st.current} events in one window (usually ~{avg:.0f})",
                        {"events": st.current, "average": round(avg, 1)},
                    )
                )
            new_datasets = sorted(st.window_datasets - st.datasets)
            if new_datasets:
                framing = not st.gate_scope and any(d.startswith(FRAMING_PREFIXES) for d in new_datasets)
                drafts.append(
                    _draft(
                        token_id,
                        st,
                        "new_dataset",
                        Severity.HIGH if framing else Severity.MEDIUM,
                        f"Ingest token '{st.name}' started sending {', '.join(new_datasets[:5])}",
                        {
                            "datasets": new_datasets[:20],
                            "known": sorted(st.datasets)[:20],
                            "gate_scope": st.gate_scope,
                        },
                    )
                )
            new_sensors = sorted(st.window_sensors - st.sensors)
            if new_sensors:
                drafts.append(
                    _draft(
                        token_id,
                        st,
                        "new_sensor",
                        Severity.MEDIUM,
                        f"Ingest token '{st.name}' sent events as new sensor id(s) {', '.join(new_sensors[:5])}",
                        {"sensor_ids": new_sensors[:20], "known": sorted(st.sensors)[:20]},
                    )
                )
        # Learn this window (also while established: a confirmed new source is not re-alerted every window).
        st.average = (
            st.current if st.average is None else (1 - EWMA_ALPHA) * st.average + EWMA_ALPHA * st.current
        )
        st.datasets |= st.window_datasets
        st.sensors |= st.window_sensors
        if len(st.datasets) > MAX_KEYS_PER_TOKEN:
            st.datasets = set(sorted(st.datasets)[:MAX_KEYS_PER_TOKEN])
        if len(st.sensors) > MAX_KEYS_PER_TOKEN:
            st.sensors = set(sorted(st.sensors)[:MAX_KEYS_PER_TOKEN])
        st.windows += 1
        st.current = 0
        st.window_datasets = set()
        st.window_sensors = set()
    return drafts


@periodic(
    "sensor.token_monitor",
    lambda s: s.detection.token_monitor_window_seconds,
    initial_delay=60.0,
    enabled=lambda s: s.detection.token_monitor_enabled,
)
async def token_monitor_job() -> None:
    from tokiwa.respond.enforcement import _persist

    try:
        drafts = evaluate()
    except Exception:
        log.exception("token monitor failed")
        return
    await _persist(drafts)
