"""What retention must never delete: the one place that decides (audit #80).

Every deletion and every body scrub in :mod:`tokiwa.retention.purge` asks :class:`Protected` first, in normal
operation and under disk pressure alike. The rules, in the order the user decided them:

1. ``audit_log`` is not handled here at all: the purge only touches it when ``retention.audit_days`` is set, and the
   capacity (pressure) retention never does.
2. **Open incidents** (``open`` / ``investigating`` / ``contained``): the incident, its alerts, the evidence
   events of those alerts, its actor sessions.
3. **Pending or active response actions** (``proposed`` / ``approved`` / ``active``): the action's incident and alert
   (and through them, everything in 2), because an approver must still be able to see why it was proposed.
4. **Deception trips**: every event a trip row refers to, and the ``deception.trip`` alerts whose evidence includes
   such an event. (The trip rows themselves are kept unless ``retention.deception_trips_days`` is set.)
5. LLM calls that belong to any of the above (``related.alert_id`` / ``incident_id`` / ``action_id``): they are
   the record of why the system proposed something.

The sets are built from the database at the start of each run (not cached between runs): an incident can be
re-opened and an action proposed at any time. Ids are strings kept in Python sets; the number is bounded by the
open work, not by the size of the history.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokiwa.db.models.deception import DeceptionTripRow
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.schemas.alerts import IncidentStatus
from tokiwa.schemas.response import ActionStatus

OPEN_INCIDENT_STATUSES = (
    IncidentStatus.OPEN.value,
    IncidentStatus.INVESTIGATING.value,
    IncidentStatus.CONTAINED.value,
)
LIVE_ACTION_STATUSES = (ActionStatus.PROPOSED.value, ActionStatus.APPROVED.value, ActionStatus.ACTIVE.value)
DECEPTION_DETECTOR = "deception.trip"  # tokiwa.detect.detectors.deception_trip
LLM_RELATED_KEYS = ("alert_id", "incident_id", "action_id")
_CHUNK = 500


def chunks(items: list[str]) -> Iterator[list[str]]:
    for i in range(0, len(items), _CHUNK):
        yield items[i : i + _CHUNK]


@dataclass
class Protected:
    incident_ids: set[str] = field(default_factory=set)
    alert_ids: set[str] = field(default_factory=set)
    event_ids: set[str] = field(default_factory=set)
    action_ids: set[str] = field(default_factory=set)
    reasons: dict[str, int] = field(default_factory=dict)  # for the log / dry run: why things are kept

    def llm_call_protected(self, related: Any) -> bool:
        if not isinstance(related, dict):
            return False
        return (
            related.get("alert_id") in self.alert_ids
            or related.get("incident_id") in self.incident_ids
            or related.get("action_id") in self.action_ids
        )

    def summary(self) -> dict[str, int]:
        return {
            "incidents": len(self.incident_ids),
            "alerts": len(self.alert_ids),
            "events": len(self.event_ids),
            "actions": len(self.action_ids),
        }


async def _alert_rows(session: AsyncSession, where: Any) -> list[tuple[str, list[str]]]:
    rows = await session.execute(select(AlertRow.id, AlertRow.evidence_event_ids).where(where))
    return [(r[0], list(r[1] or [])) for r in rows]


async def load_protected(session: AsyncSession, *, trips_cutoff: datetime | None = None) -> Protected:
    """Build the protected sets. ``trips_cutoff``: trips older than this are about to be purged and protect nothing."""
    p = Protected()

    # 2. open incidents
    open_ids = list(
        (await session.execute(select(IncidentRow.id).where(IncidentRow.status.in_(OPEN_INCIDENT_STATUSES))))
        .scalars()
        .all()
    )
    p.incident_ids.update(open_ids)
    p.reasons["open_incidents"] = len(open_ids)

    # 3. pending / active response actions -> their incident and alert
    action_alerts: set[str] = set()
    live = await session.execute(
        select(ResponseActionRow.id, ResponseActionRow.incident_id, ResponseActionRow.alert_id).where(
            ResponseActionRow.status.in_(LIVE_ACTION_STATUSES)
        )
    )
    n_actions = 0
    for action_id, incident_id, alert_id in live:
        n_actions += 1
        p.action_ids.add(action_id)
        if incident_id:
            p.incident_ids.add(incident_id)
        if alert_id:
            action_alerts.add(alert_id)
    p.reasons["live_actions"] = n_actions

    # alerts of every protected incident, and the alerts named by live actions
    for chunk in chunks(sorted(p.incident_ids)):
        for alert_id, evidence in await _alert_rows(session, AlertRow.incident_id.in_(chunk)):
            p.alert_ids.add(alert_id)
            p.event_ids.update(evidence)
    for chunk in chunks(sorted(action_alerts)):
        for alert_id, evidence in await _alert_rows(session, AlertRow.id.in_(chunk)):
            p.alert_ids.add(alert_id)
            p.event_ids.update(evidence)

    # 4. deception trips: their events, and deception alerts that cite them
    trips = select(DeceptionTripRow.event_id)
    if trips_cutoff is not None:
        trips = trips.where(DeceptionTripRow.timestamp >= trips_cutoff)
    trip_events = {e for e in (await session.execute(trips)).scalars() if e}
    p.event_ids.update(trip_events)
    p.reasons["deception_trip_events"] = len(trip_events)
    if trip_events:
        for alert_id, evidence in await _alert_rows(session, AlertRow.detector == DECEPTION_DETECTOR):
            if trip_events.intersection(evidence):
                p.alert_ids.add(alert_id)
                p.event_ids.update(evidence)
    return p


def keep(ids: Iterable[str], protected: set[str]) -> list[str]:
    """``ids`` minus the protected ones (keeps order)."""
    return [i for i in ids if i not in protected]
