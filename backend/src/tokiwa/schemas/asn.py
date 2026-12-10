"""ASN grouping of an incident's source addresses (issue #250). Display only: see :mod:`tokiwa.enrich.asn`."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AsnGroup(BaseModel):
    asn: int
    asn_org: str | None = None
    ips: list[str] = Field(default_factory=list)


class AsnGroups(BaseModel):
    """``GET /api/v1/incidents/{id}/asn-groups``.

    ``available`` is false when there is no ASN data (``reason`` says why: not configured, still loading, or the
    configured file(s) could not be read); ``groups`` / ``unknown`` are then empty. ``unknown`` holds the addresses
    that no listed range covers (or an unassigned one). ``truncated``: only the first addresses of the incident were
    looked up. ``attribution`` is the operator's credit line for the data (``detection.asn_attribution``).
    """

    available: bool
    reason: str | None = None  # not_configured | loading | load_failed
    attribution: str = ""
    groups: list[AsnGroup] = Field(default_factory=list)
    unknown: list[str] = Field(default_factory=list)
    truncated: bool = False
