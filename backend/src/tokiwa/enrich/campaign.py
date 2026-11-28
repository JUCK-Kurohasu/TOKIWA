"""Campaign enricher: group one actor across the addresses it rotates through (ADR-0008 C).

Actor sessions are keyed by address + client fingerprint, so an agent that changes its address every request (#24,
#73) is a new session, a new alert and a new proposal each time. A campaign is the coarser unit above that: the same
network prefix (IPv4 /24, IPv6 /64 by default), the same destination host and the same kind of client
(``client_fingerprint``: UA family + stable header names), active within the session idle window.

Used for alert dedupe (web detectors), correlation and proposal aggregation only; never for AI scoring, so a wrong
grouping cannot make anyone look like an AI agent. Behind a shared prefix (a corporate NAT range, CGNAT) unrelated
clients of the same kind can share a campaign: aggregated proposals are therefore never auto-approved.

State is in memory and bounded (LRU), like the sessionizer's; a restart starts new campaigns.
"""

from __future__ import annotations

import ipaddress
from collections import OrderedDict

from tokiwa.aidetect.fingerprints import client_fingerprint
from tokiwa.config import get_settings
from tokiwa.enrich.base import Enricher, register_enricher
from tokiwa.schemas.events import Event, EventKind
from tokiwa.util import new_id

MAX_CAMPAIGNS = 20_000


def campaign_prefix(ip: str | None, v4: int, v6: int) -> str | None:
    """``203.0.113.7`` -> ``203.0.113.0/24``; ``2001:db8:1:2::9`` -> ``2001:db8:1:2::/64``; None for a non-IP."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    prefix = v4 if addr.version == 4 else v6
    return str(ipaddress.ip_network((addr, prefix), strict=False))


@register_enricher
class CampaignEnricher(Enricher):
    id = "campaign"
    order = 60  # after the sessionizer (50)

    def __init__(self) -> None:
        self._live: OrderedDict[str, tuple[str, float]] = (
            OrderedDict()
        )  # key -> (campaign id, last event time)

    async def enrich(self, events: list[Event]) -> None:
        cfg = get_settings().detection
        if not cfg.campaigns_enabled:
            for e in events:
                e.campaign_id = None
            return
        idle = float(cfg.session_idle_timeout_seconds)
        for e in events:
            e.campaign_id = (
                None  # server-assigned only: a sender must not place itself in someone else's campaign
            )
            h = e.http
            if e.kind != EventKind.HTTP or h is None:
                continue
            prefix = campaign_prefix(e.source_ip, cfg.campaign_prefix_v4, cfg.campaign_prefix_v6)
            if prefix is None:
                continue
            ua = h.user_agent or (h.headers or {}).get("user-agent")
            key = f"{prefix}|{(h.host or '').lower()}|{client_fingerprint(ua, h.headers)}"
            ts = e.timestamp.timestamp()
            live = self._live.get(key)
            if live is None or ts - live[1] > idle:
                cid = new_id()
            else:
                cid = live[0]
                self._live.move_to_end(key)
            self._live[key] = (cid, max(ts, live[1]) if live and live[0] == cid else ts)
            if len(self._live) > MAX_CAMPAIGNS:
                self._live.popitem(last=False)
            e.campaign_id = cid
