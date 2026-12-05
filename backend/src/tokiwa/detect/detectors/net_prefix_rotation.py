"""``net.prefix_rotation`` (audit #201): many different addresses of one IPv6 /64 reach the protected hosts.

Why: a provider hands out a /64 per customer, so one actor has 2^64 addresses and can use a new one per request.
Everything that keys on the single address (rate limits, per-IP alerts, blocks) then never triggers. One ordinary
device uses one address, or a few (a stable one plus short-lived privacy addresses, :rfc:`4941`); a client that shows
``detection.prefix_rotation_min_addresses`` (16) or more *different* addresses of the same /64 inside
``detection.prefix_rotation_window_seconds`` (10 minutes) is, much more often than not, software cycling through
them. That is what is detected: a sign of automation, not of an attack. Those numbers are a starting point, not a
measurement (TODO(verify): tune on real traffic; see observation mode below).

Where it is wrong: a /64 that really holds many hosts -- an office or campus LAN without NAT, a hosting provider that
shares one /64 between customers, a mobile carrier gateway. Raise ``prefix_rotation_min_addresses`` or allowlist that
network (``POST /alert-suppressions`` with ``source_cidr``; the alert's ``source_ip`` is the most recent address).
IPv4 is not covered: many addresses in one /24 is normal behind NAT and shared ranges.

Observation mode (default, ``detection.prefix_rotation_observe_only = true``; decision 3B of the PR #243 review): the
thresholds above are not measured, so until they are, **every alert is INFO**. INFO never opens an incident
(``correlate.service.NEW_INCIDENT_MIN_SEVERITY`` is LOW), triage proposes nothing for it and LLM triage does not run
for it, but the alert is stored and visible, and ``details["severity_if_enforced"]`` (``low`` at the threshold,
``medium`` at 4x) records what it would have been, next to ``details["distinct_addresses"]``. The tag ``observe_only``
marks these alerts. The 4x level raises a second alert as before; in observation mode it has its own fingerprint
(suffix ``|4x``) because merging INFO into INFO keeps the first row's details, and the point of the mode is that the
data shows both tiers. Look at the alerts for a while (``rule_id = net.prefix_rotation``), raise
``prefix_rotation_min_addresses`` or allowlist the shared /64s that show up, then set
``prefix_rotation_observe_only = false`` (``TOKIWA_DETECTION__PREFIX_ROTATION_OBSERVE_ONLY=false``) to enforce.

Enforced (``observe_only = false``): LOW at the threshold, MEDIUM at 4x (the second raises the severity of the same
alert row). The alert carries one address (the latest) and the events of the most recent addresses as evidence; it never
proposes anything itself. When triage proposes a block for such an actor, it turns the evidenced addresses of one
campaign into **one proposal for the /64**, which respond never auto-approves (ADR-0008 C): the prefix can contain
uninvolved hosts, so a person decides.

The prefix is computed here from ``source.ip`` with the same function the server-side enricher
(:mod:`tokiwa.enrich.ip_prefix`) uses for ``source.ip_prefix``; the stored field is never read, because a sender can
put a value in it.

State: in this process's memory (per worker), lost on restart: after one the window starts from scratch, so an actor
is noticed one window later. Bounded: at most ``_MAX_PREFIXES`` /64s are tracked (least recently seen is dropped when
more arrive, so a flood of single-address prefixes cannot grow memory without limit and the price is that a
slow rotation inside a dropped prefix restarts its count) and ``_MAX_ADDRESSES`` addresses per prefix.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any

from tokiwa.detect.base import Detector, register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.enrich.campaign import campaign_prefix
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

_MAX_PREFIXES = 20_000
_MAX_ADDRESSES = 2_048
_EVIDENCE_MAX = 25
_TABLE_TTL = 86_400.0  # the table itself; entries age out by the window


class _Prefix:
    """Addresses of one prefix in order of last sighting: address -> (timestamp, event id)."""

    __slots__ = ("seen",)

    def __init__(self) -> None:
        self.seen: OrderedDict[str, tuple[float, str]] = OrderedDict()

    def add(self, ip: str, ts: float, event_id: str, window: float) -> None:
        self.seen.pop(ip, None)
        self.seen[ip] = (ts, event_id)
        cutoff = ts - window
        while self.seen:
            oldest = next(iter(self.seen.values()))[0]
            if oldest >= cutoff and len(self.seen) <= _MAX_ADDRESSES:
                break
            self.seen.popitem(last=False)


class _Table:
    def __init__(self) -> None:
        self.prefixes: OrderedDict[str, _Prefix] = OrderedDict()

    def get(self, prefix: str) -> _Prefix:
        st = self.prefixes.get(prefix)
        if st is None:
            st = self.prefixes[prefix] = _Prefix()
            if len(self.prefixes) > _MAX_PREFIXES:
                self.prefixes.popitem(last=False)
        else:
            self.prefixes.move_to_end(prefix)
        return st


@register_detector
class PrefixRotationDetector(Detector):
    id = "net.prefix_rotation"
    name = "Address rotation inside one IPv6 prefix"
    description = (
        "Many different addresses of the same IPv6 /64 reach the protected hosts within a short window: one actor "
        "cycling through its prefix (audit #201). A sign of automation; a shared /64 can trigger it."
    )
    category = AlertCategory.ANOMALY
    default_severity = Severity.LOW
    # All kinds: a host sensor's CONNECTION from an IPv6 peer rotates just the same.

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        cfg = ctx.settings.detection
        if not cfg.prefix_rotation_enabled:
            return []
        src = event.source
        if src is None or not src.ip or ":" not in src.ip:  # IPv6 only (and nothing to parse for IPv4)
            return []
        # Always from the address itself: ``source.ip_prefix`` is a field a sender can fill in, and although the
        # enricher overwrites it, nothing here should depend on that having run.
        prefix = campaign_prefix(src.ip, cfg.campaign_prefix_v4, cfg.campaign_prefix_v6)
        if prefix is None or ":" not in prefix:  # an IPv4-mapped address comes back as its /24
            return []
        window = cfg.prefix_rotation_window_seconds
        table = ctx.state.setdefault(self.id, "table", _Table, ttl=_TABLE_TTL)
        state = table.get(prefix)
        state.add(src.ip, event.timestamp.timestamp(), event.id, window)
        count = len(state.seen)
        threshold = cfg.prefix_rotation_min_addresses
        if count < threshold:
            return []
        # One alert per prefix per window and level (the engine would merge repeats anyway; this keeps the hot path
        # cheap). A burst that keeps growing past 4x the threshold raises the same alert row from LOW to MEDIUM
        # (observation mode: a second INFO alert, see the module doc).
        level = 2 if count >= 4 * threshold else 1
        if (ctx.state.get(self.id, f"alerted|{prefix}") or 0) >= level:
            return []
        ctx.state.set(self.id, f"alerted|{prefix}", level, ttl=window)
        recent = list(state.seen.items())[-_EVIDENCE_MAX:]
        enforced = Severity.MEDIUM if level == 2 else Severity.LOW
        observe = cfg.prefix_rotation_observe_only
        severity = Severity.INFO if observe else enforced
        fingerprint = f"{self.id}|{prefix}"
        details: dict[str, Any] = {
            "prefix": prefix,
            "distinct_addresses": count,
            "threshold": threshold,
            "window_seconds": window,
            "sample_addresses": [ip for ip, _ in recent][-10:],
        }
        tags = ["address_rotation", "ipv6", "automation"]
        if observe:
            details["severity_if_enforced"] = enforced.value
            tags.append("observe_only")
            if level == 2:
                fingerprint += "|4x"  # a row of its own: a merge would keep the first row's details
        return [
            self.draft(
                event,
                title=f"{count} addresses of {prefix} within {int(window)}s",
                description=(
                    f"{count} different source addresses of the same IPv6 prefix {prefix} were seen within "
                    f"{int(window)} seconds (threshold {threshold}). One device normally uses one or a few "
                    "addresses; cycling through many is typical of automated tooling that rotates addresses to "
                    "get around per-address limits and blocks. A /64 shared by many hosts (office or campus LAN, "
                    "shared hosting) can look the same: check who the prefix belongs to before acting. A block "
                    "on a single address will not stop this actor; any action on the prefix needs a person."
                ),
                severity=severity,
                confidence=0.6 if enforced == Severity.LOW else 0.7,
                evidence=[eid for _ip, (_ts, eid) in recent],
                entities={"source_prefix": prefix, "source_ip": src.ip},
                tags=tags,
                fingerprint=fingerprint,
                details=details,
            )
        ]
