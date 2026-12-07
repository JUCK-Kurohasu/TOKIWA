"""Host sensor (FR-01): listening sockets and TCP connections via psutil.

Every cycle produces one ``PORT_SNAPSHOT`` (the full listener list; the server's ``ports`` enricher derives
opened/closed/process_changed from consecutive snapshots) plus ``CONNECTION`` events for ESTABLISHED connections
that were not present in the previous cycle. Half-open (SYN_RECV) connections are *not* reported one by one (#216):
a cycle sends one summary ``CONNECTION`` event per local port with new half-open entries (count, distinct sources, a
few example sources; see :mod:`tokiwa.sensors.syn_summary`), so a SYN flood can neither fill the per-cycle
connection limit nor flood the server with events.

Runs unprivileged: without root, Linux hides the owning process of other users' sockets (``pid=None``) and
macOS refuses ``net_connections`` entirely. Missing process details are recorded as absent (``process=None``
or a ``ProcessInfo`` with only ``pid``) and the snapshot carries ``labels["process_info"]="partial"``; it is
never an error. If sockets cannot be enumerated at all, no snapshot is sent — an empty snapshot would make the
server believe every port closed.

psutil calls block; use :meth:`HostSensor.poll` (``asyncio.to_thread``) from async code.
"""

from __future__ import annotations

import asyncio
import logging
import platform
import socket
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from tokiwa.llm.redact import redact_text
from tokiwa.schemas.events import (
    Endpoint,
    Event,
    EventKind,
    HostInfo,
    ListeningSocket,
    NetworkInfo,
    PortInfo,
    ProcessInfo,
)
from tokiwa.sensors.cmdline import mask_argv, tokiwa_command
from tokiwa.sensors.normalize import normalize_ip
from tokiwa.sensors.syn_summary import (
    LABEL_NEW,
    LABEL_SAMPLE,
    LABEL_SOURCES,
    LABEL_TOTAL,
    SAMPLE_SOURCES,
    SUMMARY_KIND,
    SUMMARY_LABEL,
)
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

CONNECTION_STATES = frozenset({"ESTABLISHED", "SYN_RECV"})
_CMDLINE_MAX = 512
_EPHEMERAL_DEFAULT = (32768, 60999)  # Linux default net.ipv4.ip_local_port_range
_PORT_RANGE_FILE = Path("/proc/sys/net/ipv4/ip_local_port_range")


@dataclass(frozen=True)
class RawConn:
    family: int
    type: int
    laddr: tuple[str, int] | None
    raddr: tuple[str, int] | None
    status: str
    pid: int | None


def _addr(a: Any) -> tuple[str, int] | None:
    if not a:
        return None
    try:
        return str(a[0]), int(a[1])
    except (TypeError, ValueError, IndexError):
        return None


def protocol_name(family: int, sock_type: int) -> str | None:
    if sock_type == socket.SOCK_STREAM:
        base = "tcp"
    elif sock_type == socket.SOCK_DGRAM:
        base = "udp"
    else:
        return None
    return f"{base}6" if family == socket.AF_INET6 else base


def _is_loopback(ip: str | None) -> bool:
    return bool(ip) and (str(ip).startswith("127.") or ip == "::1")


ConnKey = tuple[str, str, int, str, int]


def _is_inbound(c: RawConn, lport: int, listen_ports: set[int]) -> bool:
    return c.status == "SYN_RECV" or lport in listen_ports


def _direction(c: RawConn, key: ConnKey, listen_ports: set[int]) -> str:
    _, _, lport, rip, _ = key
    if _is_loopback(rip):
        return "internal"
    return "inbound" if _is_inbound(c, lport, listen_ports) else "outbound"


def _priority(c: RawConn, key: ConnKey, listen_ports: set[int]) -> tuple[int, int]:
    """Sort key (lower first) when a cycle has more new connections than it may report: outbound before inbound
    before loopback, owned by a visible process before ownerless. (Half-open connections are summarised, never
    individual events, so they no longer compete here.)"""
    direction = _direction(c, key, listen_ports)
    return ({"outbound": 0, "inbound": 1}.get(direction, 2), 0 if c.pid else 1)


def _ephemeral_range() -> tuple[int, int]:
    try:
        lo, hi = _PORT_RANGE_FILE.read_text().split()
        return int(lo), int(hi)
    except (OSError, ValueError):
        return _EPHEMERAL_DEFAULT


class HostSensor:
    def __init__(
        self,
        sensor_id: str | None = None,
        hostname: str | None = None,
        *,
        collect_connections: bool = True,
        max_connections: int = 1000,
        ignore_ephemeral_udp: bool = True,
        ephemeral_range: tuple[int, int] | None = None,
        send_cmdline: bool = False,
        psutil_module: Any = psutil,
    ) -> None:
        self.hostname = hostname or socket.gethostname()
        self.sensor_id = sensor_id or self.hostname
        self.collect_connections = collect_connections
        self.max_connections = max_connections
        # Unconnected UDP sockets on ephemeral ports are mostly client sockets (resolvers, mDNS, QUIC);
        # reporting them as listeners would make PORT_CHANGE noisy. Trade-off: a UDP backdoor bound to an
        # ephemeral port is missed — disable via AgentSettings if that matters more.
        self.ignore_ephemeral_udp = ignore_ephemeral_udp
        # Audit #70: argv often carries passwords; it is masked (cmdline.mask_argv + redact_text) when sent, and is
        # withheld by default (audit #215: name / exe / user are still sent).
        self.send_cmdline = send_cmdline
        self._ps = psutil_module
        self._seen_conns: set[ConnKey] | None = None  # ESTABLISHED connections already reported
        self._seen_syn: set[ConnKey] = (
            set()
        )  # half-open entries of the previous cycle (bounded by the kernel queue)
        self.connections_new = 0  # new (individual, i.e. ESTABLISHED) connections seen in the last cycle
        self.connections_truncated = 0  # of those, not reported yet (over max_connections; carried over)
        self.syn_recv_new = 0  # new half-open entries in the last cycle (summarised, never truncated)
        self._ephemeral = ephemeral_range or _ephemeral_range()
        self.degraded: set[str] = set()

    # -- host / process -------------------------------------------------------------------------------
    def host_info(self) -> HostInfo:
        ips: set[str] = set()
        try:
            for addrs in self._ps.net_if_addrs().values():
                for a in addrs:
                    if a.family not in (socket.AF_INET, socket.AF_INET6):
                        continue
                    ip = str(a.address).split("%", 1)[0]
                    if _is_loopback(ip) or ip.lower().startswith("fe80"):
                        continue
                    ips.add(ip)
        except Exception:
            log.debug("net_if_addrs failed", exc_info=True)
        return HostInfo(name=self.hostname, ip=sorted(ips)[:32], os=platform.system().lower() or None)

    def _process_info(self, pid: int | None, cache: dict[int, ProcessInfo | None]) -> ProcessInfo | None:
        if not pid:
            return None
        if pid in cache:
            return cache[pid]
        ps = self._ps
        info: ProcessInfo | None
        try:
            proc = ps.Process(pid)
            values: dict[str, Any] = {}
            with proc.oneshot():
                attrs = (
                    ("name", "exe", "cmdline", "username")
                    if self.send_cmdline
                    else ("name", "exe", "username")
                )
                for attr in attrs:
                    try:
                        values[attr] = getattr(proc, attr)()
                    except (ps.AccessDenied, ps.ZombieProcess):
                        self.degraded.add("process_details")
                        values[attr] = None
            cmd = values.get("cmdline") if self.send_cmdline else None
            cmdline = None
            if isinstance(cmd, list | tuple | str) and cmd:
                # TOKIWA's own Gate / Agent / server: subcommand only, never its arguments (issue #214).
                cmdline = tokiwa_command(cmd) or mask_argv(cmd)
            cmdline = redact_text(cmdline) if cmdline else None
            info = ProcessInfo(
                pid=pid,
                name=values.get("name") or None,
                exe=values.get("exe") or None,
                cmdline=cmdline[:_CMDLINE_MAX] if cmdline else None,
                username=values.get("username") or None,
            )
        except ps.NoSuchProcess:
            info = ProcessInfo(pid=pid)  # exited between enumeration and lookup
        except ps.AccessDenied:
            self.degraded.add("process_details")
            info = ProcessInfo(pid=pid)
        except Exception:
            log.debug("process lookup failed for pid %s", pid, exc_info=True)
            info = ProcessInfo(pid=pid)
        cache[pid] = info
        return info

    # -- sockets --------------------------------------------------------------------------------------
    def raw_connections(self) -> list[RawConn]:
        ps = self._ps
        try:
            return [
                RawConn(c.family, c.type, _addr(c.laddr), _addr(c.raddr), str(c.status), c.pid)
                for c in ps.net_connections(kind="inet")
            ]
        except ps.AccessDenied:
            # macOS / hardened kernels: fall back to the processes we are allowed to inspect.
            self.degraded.add("net_connections")
        out: list[RawConn] = []
        for proc in ps.process_iter():
            try:
                conns = proc.net_connections(kind="inet")
            except (ps.NoSuchProcess, ps.AccessDenied):
                continue
            for c in conns:
                out.append(RawConn(c.family, c.type, _addr(c.laddr), _addr(c.raddr), str(c.status), proc.pid))
        return out

    def _listeners(self, conns: list[RawConn], cache: dict[int, ProcessInfo | None]) -> list[ListeningSocket]:
        found: dict[tuple[str, str, int], ListeningSocket] = {}
        lo, hi = self._ephemeral
        for c in conns:
            proto = protocol_name(c.family, c.type)
            if proto is None or c.laddr is None:
                continue
            bind_ip, port = c.laddr
            if proto.startswith("tcp"):
                if c.status != "LISTEN":
                    continue
            else:
                if c.raddr is not None:
                    continue  # connected UDP socket = client
                if self.ignore_ephemeral_udp and lo <= port <= hi:
                    continue
            key = (proto, bind_ip, port)
            if c.pid is None:
                self.degraded.add("socket_owner_hidden")  # Linux without root: other users' sockets
            proc = self._process_info(c.pid, cache)
            existing = found.get(key)
            if existing is None or (existing.process is None and proc is not None):
                found[key] = ListeningSocket(protocol=proto, bind_ip=bind_ip, port=port, process=proc)
        return sorted(found.values(), key=lambda s: (s.protocol, s.port, s.bind_ip))

    def _connection_events(
        self,
        conns: list[RawConn],
        listeners: list[ListeningSocket],
        cache: dict[int, ProcessInfo | None],
        host: HostInfo,
    ) -> list[Event]:
        listen_ports = {s.port for s in listeners if s.protocol.startswith("tcp")}
        current: dict[ConnKey, RawConn] = {}
        half_open: dict[ConnKey, RawConn] = {}
        for c in conns:
            if c.status not in CONNECTION_STATES or c.laddr is None or c.raddr is None:
                continue
            proto = protocol_name(c.family, c.type)
            if proto is None or not proto.startswith("tcp"):
                continue
            lip, rip = normalize_ip(c.laddr[0]) or c.laddr[0], normalize_ip(c.raddr[0]) or c.raddr[0]
            key: ConnKey = (proto, lip, c.laddr[1], rip, c.raddr[1])
            (half_open if c.status == "SYN_RECV" else current)[key] = c
        # Half-open entries are summarised (#216). Tracked apart from ESTABLISHED ones: the same 5-tuple that was seen
        # half-open and is established now is a new, individually reported connection.
        summaries = self._syn_summaries(half_open, host)
        previous = self._seen_conns or set()
        new_keys = [k for k in current if k not in previous]
        self.connections_new = len(new_keys)
        self.connections_truncated = 0
        if len(new_keys) > self.max_connections:
            # Audit #121: report the most telling connections first (a C2 channel must not drown in a burst of
            # loopback / half-open noise), and keep the rest *unseen* so they are reported in a later cycle
            # instead of silently becoming "known".
            new_keys.sort(key=lambda k: _priority(current[k], k, listen_ports))
            self.connections_truncated = len(new_keys) - self.max_connections
            log.warning(
                "host sensor: %d new connections this cycle, reporting %d now and carrying %d over",
                len(new_keys),
                self.max_connections,
                self.connections_truncated,
            )
            new_keys = new_keys[: self.max_connections]
        # seen = still-open connections already reported + the ones reported now (never the carried-over ones)
        self._seen_conns = {k for k in current if k in previous} | set(new_keys)
        ts = utcnow()
        events: list[Event] = []
        for key in new_keys:
            proto, lip, lport, rip, rport = key
            c = current[key]
            direction = _direction(c, key, listen_ports)
            inbound = _is_inbound(c, lport, listen_ports)
            local, remote = Endpoint(ip=lip, port=lport), Endpoint(ip=rip, port=rport)
            src, dst = (remote, local) if inbound else (local, remote)
            proc = self._process_info(c.pid, cache)
            events.append(
                Event(
                    timestamp=ts,
                    kind=EventKind.CONNECTION,
                    dataset="host.connections",
                    sensor_id=self.sensor_id,
                    host=host,
                    source=src,
                    destination=dst,
                    network=NetworkInfo(transport="tcp", direction=direction, state=c.status, process=proc),
                    process=proc,
                    message=f"{direction} {src.ip}:{src.port} -> {dst.ip}:{dst.port} {c.status}",
                )
            )
        return [*events, *summaries]

    def _syn_summaries(self, half_open: dict[ConnKey, RawConn], host: HostInfo) -> list[Event]:
        """One ``CONNECTION`` summary per local port with half-open entries that were not there last cycle (#216).

        Bounded by the number of listening ports, so these do not count against ``max_connections``. A port whose
        half-open entries are all old (a stuck connection) produces nothing, so it is not repeated every cycle.
        """
        new = [k for k in half_open if k not in self._seen_syn]
        self._seen_syn = set(half_open)
        self.syn_recv_new = len(new)
        if not new:
            return []
        total_by_port: Counter[int] = Counter(k[2] for k in half_open)
        by_port: dict[int, list[ConnKey]] = {}
        for k in new:
            by_port.setdefault(k[2], []).append(k)
        ts = utcnow()
        events: list[Event] = []
        for lport, keys in sorted(by_port.items()):
            per_source = Counter(k[3] for k in keys)
            sample = [ip for ip, _ in sorted(per_source.items(), key=lambda kv: (-kv[1], kv[0]))]
            local_ip = Counter(k[1] for k in keys).most_common(1)[0][0]
            direction = "internal" if all(_is_loopback(ip) for ip in per_source) else "inbound"
            labels = {
                SUMMARY_LABEL: SUMMARY_KIND,
                LABEL_NEW: str(len(keys)),
                LABEL_TOTAL: str(total_by_port[lport]),
                LABEL_SOURCES: str(len(per_source)),
                LABEL_SAMPLE: ",".join(sample[:SAMPLE_SOURCES]),
            }
            events.append(
                Event(
                    timestamp=ts,
                    kind=EventKind.CONNECTION,
                    dataset="host.connections",
                    sensor_id=self.sensor_id,
                    host=host,
                    source=None,  # half-open sources are spoofable: never an actor (see syn_summary)
                    destination=Endpoint(ip=local_ip, port=lport),
                    network=NetworkInfo(transport="tcp", direction=direction, state="SYN_RECV"),
                    labels=labels,
                    message=(
                        f"{direction} {len(keys)} new half-open (SYN_RECV) connections from {len(per_source)} "
                        f"source(s) to {local_ip}:{lport} ({total_by_port[lport]} half-open in total); "
                        f"examples: {', '.join(sample[:3])}"
                    ),
                )
            )
        return events

    # -- entry points ---------------------------------------------------------------------------------
    def collect_events(self) -> list[Event]:
        """One collection cycle (blocking)."""
        self.degraded = set()
        try:
            conns = self.raw_connections()
        except Exception:
            log.exception("host sensor: cannot enumerate sockets; skipping this cycle")
            return []
        cache: dict[int, ProcessInfo | None] = {}
        host = self.host_info()
        listeners = self._listeners(conns, cache)
        snapshot_ts = utcnow()
        # Connections first: their process lookups and the truncation count belong on the snapshot's labels.
        connections = (
            self._connection_events(conns, listeners, cache, host) if self.collect_connections else []
        )
        labels: dict[str, str] = {}
        message = f"{len(listeners)} listening sockets"
        if self.collect_connections and self.connections_truncated:
            # Audit #121: the saturation itself is a signal (server side: detector ``sensor.health``).
            self.degraded.add("connections_truncated")
            labels["connections_new"] = str(self.connections_new)
            labels["connections_truncated"] = str(self.connections_truncated)
            message += (
                f"; {self.connections_new} new connections, {self.connections_truncated} over the per-cycle "
                f"limit of {self.max_connections} carried over to the next cycle"
            )
        if self.degraded - {"connections_truncated"}:
            labels["process_info"] = "partial"
        if self.degraded:
            labels["degraded"] = ",".join(sorted(self.degraded))
        snapshot = Event(
            timestamp=snapshot_ts,
            kind=EventKind.PORT_SNAPSHOT,
            dataset="host.ports",
            sensor_id=self.sensor_id,
            host=host,
            port=PortInfo(listeners=listeners),
            message=message,
            labels=labels,
        )
        return [snapshot, *connections]

    async def poll(self) -> list[Event]:
        return await asyncio.to_thread(self.collect_events)
