"""Small helpers shared by the ``ai.*`` / ``llm_app.*`` detectors (kept out of ``detect/detectors`` so the
auto-importer does not treat them as a detector family)."""

from __future__ import annotations

import ipaddress

from tokiwa.aidetect.fingerprints import actor_key
from tokiwa.schemas.events import Event


def event_actor_key(event: Event) -> str:
    h = event.http
    ua = (h.user_agent or (h.headers or {}).get("user-agent")) if h else None
    return actor_key(event.session_id, event.source_ip, ua, h.headers if h else None)


def ipv6_scope(ip: str | None) -> str | None:
    """The /64 of an IPv6 source address (``2001:db8:0:5::/64``), ``None`` for IPv4 and anything unparsable.

    A /64 is normally one subscriber's LAN, and a client inside it can take any of 2**64 addresses, so a /64 is the
    unit an actor rotates over (ADR-0009, #183 (3)). IPv4-mapped addresses (``::ffff:a.b.c.d``) are IPv4.
    """
    if not ip or ":" not in ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return None
    if not isinstance(addr, ipaddress.IPv6Address) or addr.ipv4_mapped is not None:
        return None
    return str(ipaddress.ip_network((int(addr) >> 64 << 64, 64)))


def event_state_key(event: Event) -> str:
    """Key of the detector state that has to survive a change of source address (``ai.semantic_recon`` /
    ``ai.adaptive_mutation``).

    IPv4 keeps :func:`event_actor_key` (the actor session: one address, one client fingerprint). IPv6 uses the /64 plus
    the client fingerprint instead of the session, which ends with every new address of a rotating client.
    """
    scope = ipv6_scope(event.source_ip)
    if scope is None:
        return event_actor_key(event)
    h = event.http
    ua = (h.user_agent or (h.headers or {}).get("user-agent")) if h else None
    return actor_key(None, scope, ua, h.headers if h else None)


def base_entities(event: Event) -> dict[str, str]:
    """Correlation entities: ``session_id`` (actor session), ``host`` and ``path`` when known."""
    ent: dict[str, str] = {}
    if event.session_id:
        ent["session_id"] = event.session_id
    h = event.http
    if h is not None:
        if h.host:
            ent["host"] = h.host[:255]
        if h.path:
            ent["path"] = h.path.split("?", 1)[0][:255]
    return ent


def referer_of(event: Event) -> str | None:
    h = event.http
    if h is None:
        return None
    return h.referrer or (h.headers or {}).get("referer")


def clip(text: str | None, n: int = 200) -> str:
    return (text or "")[:n]
