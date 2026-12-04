"""IP prefix enricher: ``source.ip_prefix`` = the network the source address belongs to (audit #201).

IPv4 gets its /24 and IPv6 its /64 (``detection.campaign_prefix_v4`` / ``campaign_prefix_v6``, the same lengths and
the same :func:`~tokiwa.enrich.campaign.campaign_prefix` the campaign enricher uses). An actor with a /64 owns 2^64
addresses and can use a new one per request, so detection and correlation that key on the single address
(``source.ip``) miss it; the prefix is the key that survives the rotation.

Computed here, on the server, and not by the Gate: a value a sensor sends is not trusted (an ingest-only token could
otherwise label another network's traffic with a prefix of its choosing, the same family as #40). Whatever arrives in
``source.ip_prefix`` or ``destination.ip_prefix`` is discarded first; only the source gets a value, and only from
its own ``ip``. Independent of ``detection.campaigns_enabled`` and of the event kind (a host sensor's connection
from an IPv6 peer has a prefix too). Stateless.
"""

from __future__ import annotations

from tokiwa.config import get_settings
from tokiwa.enrich.base import Enricher, register_enricher
from tokiwa.enrich.campaign import campaign_prefix
from tokiwa.schemas.events import Event


@register_enricher
class IpPrefixEnricher(Enricher):
    id = "ip_prefix"
    order = 55  # before the campaign enricher (60), after the sessionizer (50)

    async def enrich(self, events: list[Event]) -> None:
        cfg = get_settings().detection
        for e in events:
            if e.destination is not None:
                e.destination.ip_prefix = None  # Endpoint is shared: a sender could put one on either side
            src = e.source
            if src is None:
                continue
            src.ip_prefix = campaign_prefix(src.ip, cfg.campaign_prefix_v4, cfg.campaign_prefix_v6)
