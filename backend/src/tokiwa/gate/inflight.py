"""Requests the Gate is handling right now (audit #191, follow-up of #39).

The ``gate.http`` event of a request is built when the response is complete, so a request that never completes
(a stalled upstream, a handler stuck on a crafted input, a client that holds the connection) is invisible until it
ends -- and an operator looking at ``/__tokiwa/health`` could not tell "idle" from "all workers are stuck". This
module keeps the list and answers two questions: how many / how old (health), and which ones are old enough that
the SOC should hear about them before they finish (one ``gate.health`` event per request, bounded).

Cost on the request path: one dict insert and one delete. Entries are kept in start order (monotonic clock), so the
sweep stops at the first request younger than the threshold and a quiet Gate does no work at all.

A request held by the tarpit on purpose (up to 30 s) is not "long-running": its delay is subtracted from its age.
"""

from __future__ import annotations

import copy
import itertools
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from tokiwa.deception.honey_label import HONEY_LABEL
from tokiwa.gate.capture import EventBuilder, Exchange
from tokiwa.schemas.events import Event, EventKind

TARPIT_LABEL = "gate.tarpit_ms"
REQUEST_ID_LABEL = "gate.request_id"
# Sent as ``gate.health`` (CUSTOM): that dataset is accepted from every token even when it is bound to other
# datasets (ingest.ALWAYS_ALLOWED_DATASETS), and the web detectors (HTTP events only) do not count the request twice.
HEALTH_DATASET = "gate.health"


class Tracked:
    """One request in flight. ``reported`` flips once, so a request is announced at most one time."""

    __slots__ = ("ex", "reported", "started")

    def __init__(self, ex: Exchange, started: float) -> None:
        self.ex = ex
        self.started = started
        self.reported = False


@dataclass
class InflightStats:
    reported: int = 0  # in-progress events sent
    suppressed: int = 0  # due, but over the per-minute cap

    def as_dict(self) -> dict[str, int]:
        return {"reported": self.reported, "suppressed": self.suppressed}


class InflightTracker:
    def __init__(
        self,
        clock: Callable[[], float],
        *,
        report_after_seconds: float,
        max_reports_per_minute: int,
    ) -> None:
        self._clock = clock
        self.report_after = report_after_seconds
        self.max_per_minute = max_reports_per_minute
        self._active: dict[int, Tracked] = {}
        self._ids = itertools.count(1)
        self._window_start = 0.0
        self._window_count = 0
        self.stats = InflightStats()

    def start(self, ex: Exchange) -> int:
        key = next(self._ids)
        self._active[key] = Tracked(ex, self._clock())
        return key

    def finish(self, key: int) -> None:
        self._active.pop(key, None)

    def __len__(self) -> int:
        return len(self._active)

    @staticmethod
    def _held(ex: Exchange) -> float:
        """Seconds the tarpit held this request on purpose."""
        try:
            return int(ex.labels.get(TARPIT_LABEL, "0")) / 1000.0
        except ValueError:
            return 0.0

    def age(self, t: Tracked, now: float) -> float:
        return max(0.0, now - t.started - self._held(t.ex))

    def age_now(self, t: Tracked) -> float:
        return self.age(t, self._clock())

    def snapshot(self) -> dict[str, object]:
        """For ``/__tokiwa/health``: how many are in flight and how long the oldest has been (tarpit time excluded)."""
        now = self._clock()
        oldest = max((self.age(t, now) for t in self._active.values()), default=0.0)
        return {
            "count": len(self._active),
            "oldest_seconds": round(oldest, 3),
            "report_after_seconds": self.report_after,
            **self.stats.as_dict(),
        }

    def due(self) -> list[Tracked]:
        """Requests to announce now: older than the threshold, not announced before, within the per-minute cap.

        Marks them reported (also those over the cap, which are counted in ``suppressed`` and never retried: one
        announcement per request, and a flood of long requests must not become a flood of events).
        """
        if self.report_after <= 0 or not self._active:
            return []
        now = self._clock()
        if now - self._window_start >= 60.0:
            self._window_start, self._window_count = now, 0
        out: list[Tracked] = []
        for t in self._active.values():
            if now - t.started < self.report_after:
                break  # start order: the rest are younger still
            if t.reported or self.age(t, now) < self.report_after:
                continue
            t.reported = True
            if self.max_per_minute and self._window_count >= self.max_per_minute:
                self.stats.suppressed += 1
                continue
            self._window_count += 1
            self.stats.reported += 1
            out.append(t)
        return out


def progress_event(builder: EventBuilder, ex: Exchange, age_seconds: float, in_flight: int) -> Event:
    """The "still running" event for ``ex`` (not finished: no status, ``duration_ms`` = elapsed so far).

    Built from a copy of the exchange through the normal :class:`EventBuilder`, so redaction is the same as for the
    final event and building it changes nothing on ``ex`` (``build()`` finishes the exchange and adds tags). The
    label ``gate.request_id`` is put on ``ex`` itself, so the ``gate.http`` event written when the request ends
    carries the same id and the two can be joined.
    """
    ex.labels.setdefault(REQUEST_ID_LABEL, secrets.token_hex(8))
    snap = copy.copy(ex)
    snap.tags = list(ex.tags)
    snap.labels = dict(ex.labels)
    built = builder.build(snap)[0]
    http = built.http
    where = f"{http.method} {http.path}" if http else "request"
    labels = dict(built.labels)
    labels.pop(
        HONEY_LABEL, None
    )  # the final gate.http event carries it; a second copy would trip the same asset twice
    labels.update(
        {
            "health.inflight": "1",
            "health.inflight_age_seconds": f"{age_seconds:.1f}",
            "health.inflight_count": str(in_flight),
        }
    )
    tags = ["gate:health", "gate:in_progress", *(t for t in built.tags if not t.startswith("gate:health"))]
    return Event(
        timestamp=ex.started_at,
        kind=EventKind.CUSTOM,
        dataset=HEALTH_DATASET,
        sensor_id=built.sensor_id,
        message=f"Gate request still in progress after {age_seconds:.0f}s: {where}",
        source=built.source,
        destination=built.destination,
        http=http,
        tags=list(dict.fromkeys(tags)),
        labels=labels,
    )
