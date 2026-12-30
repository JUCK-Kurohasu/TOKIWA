"""Does the upstream already answer a path a decoy would take over? (audit #226)

A decoy is answered by the Gate for *every* visitor and never forwarded (docs/deception.md). Putting one on a path the
protected application really serves therefore breaks that route for legitimate users. The Gate cannot know this when the
decoy is created, but it has already reported what the upstream answered: each exchange is a ``gate.http`` event with
the upstream's status. This module reads those events.

What counts as "the upstream answered": a ``gate.http`` event with a 2xx / 3xx status that the Gate did **not** produce
itself. Every Gate-generated answer carries its own tag (``gate:decoy`` for a served decoy - which is a 200 - and
``gate:deceive`` / ``gate:decoy_generic`` / ``gate:blocked`` / ``gate:rate_limited`` / ``gate:protected_path`` ...;
``gate.action`` in the labels says the same: ``proxy`` is the only value that was forwarded). The tags are read from
the ``tags`` column so the big ``data`` document is never loaded.

Limits (said in the docs too): only paths a client requested through the Gate in the window are visible; a path
nobody requested is "not seen", not "not served". Matching uses the Gate's own path keys (``ProtectedPaths``: case,
percent / double encoding, ``;params``, trailing dots), but the SQL narrowing is a case-insensitive substring match on
the path's last segment, so an unusual spelling that is not even a substring can be missed. Events come from sensors
holding an ingest token and are not authenticated further.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokiwa.config import DeceptionSettings
from tokiwa.db.models.telemetry import EventRow
from tokiwa.gate.policy import ProtectedPaths, match_key
from tokiwa.util import ensure_utc, utcnow

DATASET = "gate.http"
# Tags of answers the Gate gave itself (gate.app). None of these means "the upstream serves this path".
GATE_OWN_ANSWER_TAGS = frozenset(
    {
        "gate:decoy",
        "gate:decoy_generic",
        "gate:deceive",
        "gate:blocked",
        "gate:rate_limited",
        "gate:protected_path",
        "gate:upstream_error",
        "gate:conn_limit",
        "gate:tarpit_overflow",
        "gate:too_many_headers",
        "gate:headers_too_large",
        "gate:websocket_unsupported",
        "gate:slow_body",
        "gate:body_timeout",
        "gate:client_disconnect",
    }
)


@dataclass(frozen=True, slots=True)
class UpstreamEvidence:
    """What the Gate reported about the upstream answering a path. Values come from stored (already masked) events."""

    count: int
    at_least: bool  # the scan limit was reached: the real number can be higher
    last_seen: datetime
    last_status: int
    window_days: int

    def describe(self, path: str) -> str:
        n = f"at least {self.count}" if self.at_least else str(self.count)
        return (
            f"the upstream already answers {path!r}: {n} gate.http event(s) in the last {self.window_days} day(s) "
            f"were served by the upstream with a 2xx/3xx status (latest {ensure_utc(self.last_seen).isoformat()}, "
            f"status {self.last_status})"
        )


@dataclass(frozen=True, slots=True)
class UpstreamCheck:
    """Outcome of one check. ``verified`` is False when there was nothing to check against."""

    evidence: UpstreamEvidence | None = None
    checked: bool = True  # False: the check is switched off (deception.upstream_check_enabled)
    verified: bool = True  # False: no gate.http event at all in the window, so "not found" proves nothing

    @property
    def state(self) -> str:
        if not self.checked:
            return "off"
        if self.evidence is not None:
            return "upstream_route_found"
        return "clear" if self.verified else "unverified"


def _needle(path: str) -> str | None:
    """Last segment of the Gate's match key of the path ("/admin/*" -> "admin"), for the SQL narrowing."""
    base = path[:-1] if path.endswith("*") else path
    segments = [s for s in match_key(base).split("/") if s]
    return segments[-1] if segments else None


def is_upstream_answer(tags: list[str] | None) -> bool:
    return not (set(tags or ()) & GATE_OWN_ANSWER_TAGS)


async def has_gate_events(session: AsyncSession, window: timedelta) -> bool:
    """Is there any gate.http event in the window? (cheap: indexed timestamp, LIMIT 1)"""
    since = utcnow() - window
    row = await session.execute(
        select(EventRow.id).where(EventRow.dataset == DATASET, EventRow.timestamp >= since).limit(1)
    )
    return row.first() is not None


async def find_upstream_route(session: AsyncSession, path: str, settings: DeceptionSettings) -> UpstreamCheck:
    """Recent upstream 2xx/3xx answers to ``path`` (a decoy path as stored: exact, or a prefix ending in ``*``)."""
    if not settings.upstream_check_enabled:
        return UpstreamCheck(checked=False)
    window = timedelta(days=settings.upstream_check_window_days)
    matcher, rejected = ProtectedPaths.build([path])
    needle = _needle(path)
    if rejected or needle is None:  # a catch-all is refused at creation anyway
        return UpstreamCheck()
    stmt = (
        select(EventRow.timestamp, EventRow.http_path, EventRow.http_status, EventRow.tags)
        .where(
            EventRow.dataset == DATASET,
            EventRow.timestamp >= utcnow() - window,
            EventRow.http_status >= 200,
            EventRow.http_status < 400,
            EventRow.http_path.icontains(needle, autoescape=True),
        )
        .order_by(EventRow.timestamp.desc())
        .limit(settings.upstream_check_max_events)
    )
    rows = (await session.execute(stmt)).all()
    count = 0
    latest: tuple[datetime, int] | None = None
    for ts, event_path, status, tags in rows:
        if not event_path or status is None or not is_upstream_answer(tags):
            continue
        if matcher.match(event_path) is None:
            continue
        count += 1
        if latest is None:  # rows are newest first
            latest = (ts, int(status))
    if latest is None:
        return UpstreamCheck(verified=await has_gate_events(session, window))
    return UpstreamCheck(
        evidence=UpstreamEvidence(
            count=count,
            at_least=len(rows) >= settings.upstream_check_max_events,
            last_seen=latest[0],
            last_status=latest[1],
            window_days=settings.upstream_check_window_days,
        )
    )
