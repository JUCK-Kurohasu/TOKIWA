"""``GET /api/v1/incidents/{id}/asn-groups``: an incident's source addresses grouped by ASN (issue #250).

Display only. The grouping is computed at request time from the loaded ASN table (:mod:`tokiwa.enrich.asn`), so it
also covers incidents created before the file was placed. It feeds nothing else: not correlation, not triage, not a
response proposal (an ASN can hold millions of unrelated users).
"""

from __future__ import annotations

import ipaddress

from fastapi import APIRouter, HTTPException, status

from tokiwa.api.deps import CurrentUser, DbSession
from tokiwa.db.models.detection import IncidentRow
from tokiwa.enrich import asn as asn_data
from tokiwa.schemas.asn import AsnGroup, AsnGroups

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

MAX_ADDRESSES = 2000  # an incident's address list can be long; more than this is cut (``truncated``)


def _sort_key(ip: str) -> tuple[int, int, str]:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return (9, 0, ip)
    return (a.version, int(a), ip)


@router.get("/{incident_id}/asn-groups", response_model=AsnGroups)
async def incident_asn_groups(incident_id: str, session: DbSession, user: CurrentUser) -> AsnGroups:
    row = await session.get(IncidentRow, incident_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
    table = asn_data.current_table()
    if table is None:
        return AsnGroups(available=False, reason=asn_data.reason() or "load_failed")
    ips = list(dict.fromkeys(str(i) for i in (row.source_ips or []) if i))
    truncated = len(ips) > MAX_ADDRESSES
    groups: dict[int, AsnGroup] = {}
    unknown: list[str] = []
    for ip in ips[:MAX_ADDRESSES]:
        rec = table.lookup(ip)
        if rec is None:
            unknown.append(ip)
            continue
        g = groups.setdefault(rec.asn, AsnGroup(asn=rec.asn, asn_org=rec.org))
        g.ips.append(ip)
    for g in groups.values():
        g.ips.sort(key=_sort_key)
    unknown.sort(key=_sort_key)
    ordered = sorted(groups.values(), key=lambda g: (-len(g.ips), g.asn))
    return AsnGroups(
        available=True,
        attribution=asn_data.attribution(),
        groups=ordered,
        unknown=unknown,
        truncated=truncated,
    )
