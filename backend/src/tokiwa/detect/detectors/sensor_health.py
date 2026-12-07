"""Sensor health: the agent says part of its telemetry did not reach TOKIWA (audit #121 / #131).

* ``sensor.connections_truncated`` (PORT_SNAPSHOT label ``connections_truncated``): a host sensor cycle had more
  new connections than ``agent.max_connections_per_cycle``. The overflow is carried over to the next cycle, but
  a burst of established / loopback connections is also how an attacker on the host would try to hide a C2 channel,
  so the saturation itself is worth a look. Only established / loopback individual connections are counted: SYN_RECV
  (half-open) sockets are not individual connections but a per-port count summary (``connection_summary=syn_recv``).
* ``sensor.log_parse_failures`` (``agent.health`` events): a log source had lines it could not parse or
  timestamps it could not interpret (wrong ``log_format`` / ``escape``, unknown time format). Silent loss of
  telemetry is a detection gap, and with a hand-written nginx format a client could provoke it on purpose.
  Offset-less timestamps alone (``health.naive_time``) do not alert: they are often correct UTC; the agent warns.

* ``sensor.log_lag`` (``agent.health`` ``health.type=stats``): a log source's lag (file size minus read position) reached
  ``agent.log_lag_alert_bytes``. A flood of log lines is also how an attacker would delay detection, and a lagging
  agent sees the attack late (audit #196).
* ``sensor.log_gap_at_start`` (``health.type=startup``): after a restart the agent knows that bytes were rotated away
  or rewritten while it was stopped and can no longer read them (audit #200). The count is a lower bound.
* ``sensor.agent_events_dropped`` (``health.type=poison``): the shipper dropped events the server kept answering HTTP 5xx for
  while it accepted other events (audit #189). Such an event is either a bug or crafted input; ids only, no content.

``sensor.log_parse_failures`` keeps reading the *parse* reports (no ``health.type``, or ``parse``) only; the cumulative
counters of the stats reports have other label names (``health.*_total``) and are not read as new problems.

No source IP is attached on purpose: these alerts are about the sensor, and response proposals must not target
anything because of them.
"""

from __future__ import annotations

from tokiwa.detect.base import Detector, register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event, EventKind
from tokiwa.util import short_hash


def _host(event: Event) -> str:
    return event.host.name if event.host and event.host.name else (event.sensor_id or "unknown")


def _details(event: Event) -> dict[str, str]:
    return {k: v for k, v in event.labels.items() if k.startswith("health.")}


def _int(value: str | None) -> int:
    try:
        return int(value or 0)
    except ValueError:
        return 0


@register_detector
class ConnectionsTruncatedDetector(Detector):
    id = "sensor.connections_truncated"
    name = "Host sensor connection limit reached"
    description = "More new connections in one host-sensor cycle than the agent may report (audit #121)."
    category = AlertCategory.ANOMALY
    kinds = frozenset({EventKind.PORT_SNAPSHOT})
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        truncated = _int(event.labels.get("connections_truncated"))
        if truncated <= 0:
            return []
        host = _host(event)
        total = _int(event.labels.get("connections_new"))
        return [
            self.draft(
                event,
                title=f"Host sensor on {host} saw {total} new connections in one cycle ({truncated} deferred)",
                description=(
                    f"The host sensor on {host} found {total} new TCP connections in one cycle; {truncated} exceeded "
                    "agent.max_connections_per_cycle and are reported in the following cycles (established "
                    "outbound connections first). A burst of established or loopback connections can be an attempt "
                    "to hide a command-and-control channel; check the connections reported around this time."
                ),
                confidence=0.5,
                entities={"host": host},
                tags=["sensor", "saturation"],
                fingerprint=f"{self.id}|{short_hash(host, 32)}",
                details={"connections_new": total, "connections_truncated": truncated},
            )
        ]


@register_detector
class LogParseFailuresDetector(Detector):
    id = "sensor.log_parse_failures"
    name = "Log lines the agent could not read"
    description = "A tailed log had unparseable lines or uninterpretable timestamps (audit #131)."
    category = AlertCategory.ANOMALY
    kinds = frozenset({EventKind.CUSTOM})
    default_severity = Severity.LOW

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        if event.dataset != "agent.health" or event.labels.get("health.type", "parse") != "parse":
            return []
        unparsed = _int(event.labels.get("health.unparsed"))
        bad_time = _int(event.labels.get("health.bad_time"))
        dropped = _int(
            event.labels.get("health.dropped_bytes")
        )  # copytruncate before the agent caught up (#69)
        if unparsed <= 0 and bad_time <= 0 and dropped <= 0:
            return []
        host = _host(event)
        source = event.labels.get("health.source", "?")[:200]
        return [
            self.draft(
                event,
                title=(
                    f"Agent on {host} lost {dropped} byte(s) of {source}"
                    if dropped and not (unparsed or bad_time)
                    else f"Agent on {host} could not read {unparsed + bad_time} log record(s) from {source}"
                ),
                description=event.message or "",
                severity=Severity.MEDIUM if unparsed or dropped else Severity.LOW,
                confidence=0.6,
                entities={"host": host, "log_source": source},
                tags=["sensor", "log-format"],
                fingerprint=f"{self.id}|{short_hash(f'{host}|{source}', 32)}",
                details=_details(event),
            )
        ]


def _health_event(event: Event, type_: str) -> bool:
    return event.dataset == "agent.health" and event.labels.get("health.type") == type_


@register_detector
class LogLagDetector(Detector):
    id = "sensor.log_lag"
    name = "Agent is far behind a log"
    description = "A tailed log's lag reached agent.log_lag_alert_bytes (audit #196)."
    category = AlertCategory.ANOMALY
    kinds = frozenset({EventKind.CUSTOM})
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        if not _health_event(event, "stats"):
            return []
        limit = ctx.settings.agent.log_lag_alert_bytes
        lag = _int(event.labels.get("health.lag_bytes"))
        if limit <= 0 or lag < limit:
            return []
        host = _host(event)
        source = event.labels.get("health.source", "?")[:200]
        return [
            self.draft(
                event,
                title=f"Agent on {host} is {lag} byte(s) behind {source}",
                description=(
                    f"The agent on {host} reports a lag of {lag} bytes (file size minus read position) on "
                    f"{source}; threshold agent.log_lag_alert_bytes={limit}. Events from this log arrive late, so "
                    "detections on it are late too. Causes: a burst of log lines (also a way to delay "
                    "detection), a slow server or shipper, an agent that cannot keep up."
                ),
                confidence=0.6,
                entities={"host": host, "log_source": source},
                tags=["sensor", "lag"],
                fingerprint=f"{self.id}|{short_hash(f'{host}|{source}', 32)}",
                details=_details(event),
            )
        ]


@register_detector
class LogGapAtStartDetector(Detector):
    id = "sensor.log_gap_at_start"
    name = "Log bytes lost while the agent was stopped"
    description = "A log was rotated away or rewritten while the agent was stopped (audit #200)."
    category = AlertCategory.ANOMALY
    kinds = frozenset({EventKind.CUSTOM})
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        if not _health_event(event, "startup"):
            return []
        missed = _int(event.labels.get("health.missed_bytes"))
        if event.labels.get("health.missed_known") != "true" or missed <= 0:
            return []
        host = _host(event)
        source = event.labels.get("health.source", "?")[:200]
        return [
            self.draft(
                event,
                title=f"Agent on {host} could not read at least {missed} byte(s) of {source} after a restart",
                description=event.message or "",
                confidence=0.6,
                entities={"host": host, "log_source": source},
                tags=["sensor", "log-gap"],
                fingerprint=f"{self.id}|{short_hash(f'{host}|{source}', 32)}",
                details=_details(event),
            )
        ]


@register_detector
class EventsDroppedDetector(Detector):
    id = "sensor.agent_events_dropped"
    name = "Agent dropped events the server could not process"
    description = (
        "The shipper dropped events that kept getting HTTP 5xx while others were accepted (audit #189)."
    )
    category = AlertCategory.ANOMALY
    kinds = frozenset({EventKind.CUSTOM})
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        if not _health_event(event, "poison"):
            return []
        dropped = _int(event.labels.get("health.poison_dropped"))
        if dropped <= 0:
            return []
        host = _host(event)
        return [
            self.draft(
                event,
                title=f"Agent on {host} dropped {dropped} event(s) the server could not process",
                description=event.message or "",
                confidence=0.6,
                entities={"host": host},
                tags=["sensor", "poison-event"],
                fingerprint=f"{self.id}|{short_hash(host, 32)}",
                details=_details(event),
            )
        ]
