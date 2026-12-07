"""Issue #216: half-open (SYN_RECV) connections are summarised per local port instead of one event each."""

from __future__ import annotations

import socket
from collections import namedtuple
from types import SimpleNamespace
from typing import Any

import psutil

from tokiwa.config import Settings
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.detectors.net_scan import PortScanDetector
from tokiwa.schemas.events import Endpoint, Event, EventKind, NetworkInfo
from tokiwa.sensors.host import HostSensor
from tokiwa.sensors.syn_summary import (
    LABEL_NEW,
    LABEL_SAMPLE,
    LABEL_SOURCES,
    LABEL_TOTAL,
    SAMPLE_SOURCES,
    SUMMARY_KIND,
    SUMMARY_LABEL,
    summary_sources,
)

C = namedtuple("C", "family type laddr raddr status pid")
TCP, V4 = socket.SOCK_STREAM, socket.AF_INET
LISTEN_22 = C(V4, TCP, ("10.0.0.5", 22), None, "LISTEN", None)
LISTEN_80 = C(V4, TCP, ("10.0.0.5", 80), None, "LISTEN", None)


def syn(lport: int, rip: str, rport: int) -> C:
    return C(V4, TCP, ("10.0.0.5", lport), (rip, rport), "SYN_RECV", None)


def established(lport: int, rip: str, rport: int) -> C:
    return C(V4, TCP, ("10.0.0.5", lport), (rip, rport), "ESTABLISHED", None)


def _sensor(state: dict[str, list[Any]], limit: int = 1000) -> HostSensor:
    ps = SimpleNamespace(
        net_connections=lambda kind="inet": state["conns"],
        net_if_addrs=lambda: {},
        process_iter=lambda: [],
        Process=lambda pid: None,
        AccessDenied=psutil.AccessDenied,
        NoSuchProcess=psutil.NoSuchProcess,
        ZombieProcess=psutil.ZombieProcess,
    )
    return HostSensor("s", "web-1", max_connections=limit, ephemeral_range=(32768, 60999), psutil_module=ps)


def _summaries(events: list[Event]) -> list[Event]:
    return [e for e in events if e.labels.get(SUMMARY_LABEL) == SUMMARY_KIND]


def _individual(events: list[Event]) -> list[Event]:
    return [e for e in events if e.kind == EventKind.CONNECTION and SUMMARY_LABEL not in e.labels]


FLOOD_22 = [syn(22, f"198.51.100.{i % 250}", 10000 + i) for i in range(600)]


def test_flood_is_one_summary_per_port_with_counts_and_a_bounded_sample() -> None:
    state: dict[str, list[Any]] = {"conns": [LISTEN_22, LISTEN_80]}
    sensor = _sensor(state)
    sensor.collect_events()
    state["conns"] = [LISTEN_22, LISTEN_80, *FLOOD_22, syn(80, "203.0.113.9", 40000)]
    events = sensor.collect_events()

    assert _individual(events) == []  # no per-entry event
    by_port = {e.destination.port: e for e in _summaries(events) if e.destination}
    assert set(by_port) == {22, 80}
    s22 = by_port[22]
    assert s22.source is None and s22.source_ip is None  # spoofable sources are never the event's actor
    assert s22.destination is not None and s22.destination.ip == "10.0.0.5"
    assert s22.network is not None and s22.network.state == "SYN_RECV" and s22.network.direction == "inbound"
    assert s22.labels[LABEL_NEW] == "600" and s22.labels[LABEL_TOTAL] == "600"
    assert s22.labels[LABEL_SOURCES] == "250"
    sample = s22.labels[LABEL_SAMPLE].split(",")
    assert len(sample) == SAMPLE_SOURCES and len(set(sample)) == SAMPLE_SOURCES
    assert "600" in (s22.message or "") and "250" in (s22.message or "")
    assert by_port[80].labels[LABEL_SAMPLE] == "203.0.113.9"
    snap = events[0]
    assert "connections_truncated" not in snap.labels  # a SYN flood no longer saturates the connection limit


def test_summary_is_reported_when_new_entries_appear_not_every_cycle() -> None:
    state: dict[str, list[Any]] = {"conns": [LISTEN_22, *FLOOD_22[:50]]}
    sensor = _sensor(state)
    assert len(_summaries(sensor.collect_events())) == 1
    assert _summaries(sensor.collect_events()) == []  # same stuck entries: nothing new
    state["conns"] = [LISTEN_22, *FLOOD_22[:50], syn(22, "192.0.2.77", 5555)]
    (again,) = _summaries(sensor.collect_events())
    assert again.labels[LABEL_NEW] == "1" and again.labels[LABEL_TOTAL] == "51"
    assert again.labels[LABEL_SAMPLE] == "192.0.2.77"
    state["conns"] = [LISTEN_22]  # queue drained
    assert _summaries(sensor.collect_events()) == []


def test_half_open_that_becomes_established_is_reported_individually() -> None:
    """Before #216 a 5-tuple seen half-open was 'known' and its ESTABLISHED state was never reported."""
    state: dict[str, list[Any]] = {"conns": [LISTEN_22, syn(22, "198.51.100.5", 40000)]}
    sensor = _sensor(state)
    first = sensor.collect_events()
    assert len(_summaries(first)) == 1 and _individual(first) == []
    state["conns"] = [LISTEN_22, established(22, "198.51.100.5", 40000)]
    second = sensor.collect_events()
    (conn,) = _individual(second)
    assert conn.network is not None and conn.network.state == "ESTABLISHED"
    assert conn.source is not None and conn.source.ip == "198.51.100.5"
    assert _summaries(second) == []


def test_summaries_do_not_use_up_the_per_cycle_limit() -> None:
    state: dict[str, list[Any]] = {"conns": [LISTEN_22]}
    sensor = _sensor(state, limit=10)
    sensor.collect_events()
    c2 = established(22, "203.0.113.66", 51000)
    state["conns"] = [LISTEN_22, *FLOOD_22, c2]
    events = sensor.collect_events()
    assert [e.source.ip for e in _individual(events) if e.source] == ["203.0.113.66"]
    assert len(_summaries(events)) == 1 and sensor.connections_truncated == 0


# -- server side: net.port_scan reads the summaries ---------------------------------------------------------------


def _scan_summary(port: int, sources: list[str]) -> Event:
    return Event(
        kind=EventKind.CONNECTION,
        dataset="host.connections",
        destination=Endpoint(ip="10.0.0.5", port=port),
        network=NetworkInfo(transport="tcp", direction="inbound", state="SYN_RECV"),
        labels={
            SUMMARY_LABEL: SUMMARY_KIND,
            LABEL_NEW: str(len(sources)),
            LABEL_TOTAL: str(len(sources)),
            LABEL_SOURCES: str(len(sources)),
            LABEL_SAMPLE: ",".join(sources),
        },
    )


async def test_port_scan_is_detected_from_summaries(settings: Settings) -> None:
    det, ctx = PortScanDetector(), DetectionContext(settings)
    scanner = "198.51.100.23"
    drafts = []
    for i in range(settings.agent.scan_port_threshold):
        # each port's summary lists the scanner among a few unrelated half-open sources
        drafts += await det.process(_scan_summary(1000 + i, [f"203.0.113.{i + 1}", scanner]), ctx)
    assert [d.source_ip for d in drafts] == [scanner]  # explicit source_ip: the summary event has none
    d = drafts[0]
    assert d.entities == {"source_ip": scanner} and d.details["distinct_ports"] == len(
        d.details["sample_ports"]
    )
    assert d.details["failed_connections"] == settings.agent.scan_port_threshold  # SYN_RECV counts as a probe


async def test_syn_flood_on_one_port_is_not_a_port_scan(settings: Settings) -> None:
    det, ctx = PortScanDetector(), DetectionContext(settings)
    out = []
    for cycle in range(10):
        out += await det.process(_scan_summary(22, [f"198.51.100.{cycle * 20 + i}" for i in range(8)]), ctx)
    assert out == []


async def test_summary_without_a_sample_or_with_garbage_is_ignored(settings: Settings) -> None:
    det, ctx = PortScanDetector(), DetectionContext(settings)
    e = _scan_summary(22, [])
    assert await det.process(e, ctx) == []
    e.labels[LABEL_SAMPLE] = ",".join(["not-an-ip", "999.1.1.1", "", "198.51.100.1"] * 500)
    assert summary_sources(e) == ["198.51.100.1"]
    assert await det.process(e, ctx) == []
    e.labels[LABEL_SAMPLE] = ",".join(f"198.51.100.{i}" for i in range(200))
    assert len(summary_sources(e)) == 32  # never more than the parser cap, whatever the label says
