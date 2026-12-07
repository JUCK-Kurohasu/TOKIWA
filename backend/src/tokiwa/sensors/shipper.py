"""Event shipper: batches events to ``POST /api/v1/ingest/events`` with retry and an offline buffer.

* Batches of ``batch_size`` (server accepts at most 5000 per request).
* Each batch is retried with exponential backoff + jitter on network errors, 5xx and 429. After
  ``max_retries`` the shipper goes "offline": events stay buffered and the next flush is postponed with a
  growing delay, so a down server is not hammered.
* The buffer is capped at ``max_buffer`` events; when full the **oldest** events are dropped (and counted)
  because recent telemetry is the most useful when the server comes back.
* 400/413/422 mean the batch itself is unacceptable — it is dropped instead of blocking the queue forever.
  401/403 (bad token) keep the events and back off; fixing the token recovers them.
* 429 / 503 with ``Retry-After`` (seconds or an HTTP-date): the cycle stops at once and the next flush waits that
  long (capped by ``retry_after_max``) instead of the exponential backoff (audit #171 / #231). The wait is a
  ``_next_flush_at`` deadline, never a sleep: ``Agent.run`` awaits ``flush()`` inline, so sleeping there would stall
  log tailing and the host sensor.
* Audit #189 (4) B, poison events: a batch that keeps getting HTTP 5xx is split in halves to find the event
  the server chokes on (see :meth:`Shipper._isolate`). The event is dropped and only its id / kind / dataset /
  size are reported (never its content), and only with proof that the server is alive and healthy for other
  events. Everything else stays buffered.

* Heartbeat (audit #79, :meth:`Shipper.heartbeat`): an agent with nothing to send for ``heartbeat_seconds`` makes an empty
  ``POST /api/v1/ingest/heartbeat`` so the server can tell "quiet" from "dead". It is one more request on the same
  path and follows the same rules: never sent while a flush is postponed (failure or ``Retry-After``), never while
  events are buffered (the flush is the sign of life then), and a failure or a ``Retry-After`` postpones the next
  flush exactly like a failed batch. It cannot make the agent send more often than ``heartbeat_seconds``.

The token travels only in the ``X-Tokiwa-Token`` header and is never logged.
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC
from email.utils import parsedate_to_datetime
from enum import Enum

import httpx

from tokiwa.schemas.events import Event, EventKind, HostInfo
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

INGEST_PATH = "/api/v1/ingest/events"
HEARTBEAT_PATH = "/api/v1/ingest/heartbeat"
HEARTBEAT_UNSUPPORTED_RETRY_S = (
    3600.0  # an older server answers 404 / 405: ask again in an hour (a newer one may be installed)
)
SERVER_MAX_BATCH = 5000

# Statuses that say "the server could not handle this content" rather than "the server (or something in front of it)
# is unavailable": plain 5xx minus 502/503/504. 503 is the overload signal (with Retry-After); 502/504 come from a
# reverse proxy whose backend is down or restarting. Decision recorded in docs/handoff/2026-12-07-agent-shipper.md.
_NOT_CONTENT_5XX = frozenset({502, 503, 504})
_BACKPRESSURE = frozenset({429, 503})

# Bisection limits: requests per isolation pass, and failures tolerated before any request succeeded (a server
# that answers 5xx to everything is down, not poisoned: stop after three levels' worth of halves).
ISOLATE_MAX_REQUESTS = 64
ISOLATE_MAX_BLIND_FAILURES = 6
POISON_REPORT_MAX_IDS = 20

HEALTH_DATASET = "agent.health"


class _Outcome(Enum):
    OK = "ok"
    REJECTED = "rejected"  # dropped: the server will never accept this batch
    FAILED = "failed"  # kept: try again later
    SERVER_ERROR = "server_error"  # kept: every attempt was an HTTP 5xx that may be about the content


@dataclass(frozen=True)
class PoisonRecord:
    """What is reported about a dropped event. Deliberately no content: it is what the server could not take."""

    event_id: str
    kind: str
    dataset: str
    size_bytes: int


def parse_retry_after(value: str | None, *, now: Callable[[], float] = time.time) -> float | None:
    """``Retry-After`` as seconds from now: delta-seconds or an HTTP-date. Garbage / a past date -> None."""
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    if text.isascii() and text.isdigit():
        return float(int(text[:9]))  # absurdly long digit strings are clamped by the cap anyway
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)  # "-0000" is read as naive: HTTP dates are GMT
    delta = when.timestamp() - now()
    return delta if delta > 0 else None  # a date in the past carries no usable wait


def poison_health_event(
    records: list[PoisonRecord], *, sensor_id: str | None = None, host: HostInfo | None = None
) -> Event:
    """The ``agent.health`` event that tells the operator events were dropped (ids and sizes only)."""
    shown = records[:POISON_REPORT_MAX_IDS]
    listing = "; ".join(f"{r.event_id[:40]} ({r.kind}/{r.dataset[:64]}, {r.size_bytes} B)" for r in shown)
    more = f" (+{len(records) - len(shown)} more)" if len(records) > len(shown) else ""
    message = (
        f"{len(records)} event(s) dropped: the server kept answering HTTP 5xx for them while it accepted other "
        f"events. Their content is not reported. {listing}{more}"
    )
    return Event(
        timestamp=utcnow(),
        kind=EventKind.CUSTOM,
        dataset=HEALTH_DATASET,
        sensor_id=sensor_id,
        host=host,
        message=message[:1000],
        labels={
            "health.type": "poison",
            "health.source": "shipper",
            "health.poison_dropped": str(len(records)),
            "health.poison_bytes": str(sum(r.size_bytes for r in records)),
            "health.poison_events": "|".join(
                f"{r.event_id[:64]}:{r.kind}:{r.dataset[:64]}:{r.size_bytes}" for r in shown
            ),
        },
    )


@dataclass
class _Attempt:
    outcome: _Outcome
    status: int | None = None
    retry_after: float | None = None


@dataclass
class _Isolation:
    """Result of :meth:`Shipper._isolate`: how many events were delivered / refused, who is poison, what is left."""

    delivered: int = 0
    rejected: int = 0
    poison: list[Event] = field(default_factory=list)
    remaining: list[Event] = field(default_factory=list)  # back to the buffer front, original order
    retry_after: float | None = None


class Shipper:
    def __init__(
        self,
        server_url: str,
        token: str | None,
        *,
        batch_size: int = 500,
        max_buffer: int = 50_000,
        max_retries: int = 3,
        backoff_base: float = 1.0,
        backoff_max: float = 60.0,
        retry_after_max: float = 120.0,
        poison_after_failures: int = 3,
        timeout: float = 30.0,
        verify: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.batch_size = max(1, min(batch_size, SERVER_MAX_BATCH))
        self.max_buffer = max(1, max_buffer)
        self.max_retries = max(0, max_retries)
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.retry_after_max = max(0.0, retry_after_max)
        self.poison_after_failures = max(0, poison_after_failures)  # 0 = never split a failing batch
        self._sleep = sleep
        self._clock = clock
        self._wall_clock = wall_clock
        self._buffer: deque[Event] = deque()
        self._next_flush_at = 0.0
        self.consecutive_failures = 0
        self.sent = 0
        self.dropped = 0  # buffer overflow
        self.rejected = 0  # refused by the server (4xx)
        self.poison_dropped = 0  # events the server kept failing on while accepting others (#189)
        self.last_retry_after: float | None = None  # seconds the server asked for last (after the cap)
        # Called with the records of dropped poison events (the Agent turns them into an agent.health event).
        self.on_poison: Callable[[list[PoisonRecord]], None] | None = None
        self._streak_head: str | None = None  # id of the front event of the batch that keeps failing with 5xx
        self._streak = 0
        # Last time the server accepted something from us (events or a heartbeat), on the monotonic clock. Starts at
        # construction so the first heartbeat is one interval after start, not at once.
        self._last_contact = clock()
        self._heartbeat_retry_at = 0.0
        self.heartbeats = 0
        headers = {"User-Agent": "tokiwa-agent"}
        if token:
            headers["X-Tokiwa-Token"] = token
        else:
            log.warning(
                "no ingest token configured; the server will reject events (set TOKIWA_AGENT__INGEST_TOKEN)"
            )
        self._client = httpx.AsyncClient(
            base_url=server_url.rstrip("/"),
            headers=headers,
            timeout=timeout,
            verify=verify,
            transport=transport,
        )

    # -- buffer ---------------------------------------------------------------------------------------
    @property
    def pending(self) -> int:
        return len(self._buffer)

    @property
    def backing_off(self) -> bool:
        """True while the next flush is postponed (a failure, or the server's Retry-After)."""
        return self._clock() < self._next_flush_at

    def submit(self, events: Iterable[Event]) -> None:
        self._buffer.extend(events)
        self._enforce_cap()

    def _enforce_cap(self) -> None:
        overflow = len(self._buffer) - self.max_buffer
        if overflow > 0:
            for _ in range(overflow):
                self._buffer.popleft()
            self.dropped += overflow
            log.warning("shipper buffer full (%d); dropped %d oldest events", self.max_buffer, overflow)

    # -- sending --------------------------------------------------------------------------------------
    def backoff(self, attempt: int) -> float:
        delay = min(self.backoff_max, self.backoff_base * (2**attempt))
        return delay * (0.5 + random.random() / 2)  # jitter: 50-100 %

    async def flush(self, *, force: bool = False) -> int:
        """Send buffered events. Returns how many were accepted. Stops at the first undeliverable batch."""
        if not force and self._clock() < self._next_flush_at:
            return 0
        accepted = 0
        while self._buffer:
            n = min(self.batch_size, len(self._buffer))
            batch = [self._buffer.popleft() for _ in range(n)]
            outcome = await self._send_with_retry(batch)
            if outcome is _Outcome.OK:
                accepted += n
                self.sent += n
                self.consecutive_failures = 0
                self._reset_streak()
                continue
            if outcome is _Outcome.REJECTED:
                self.rejected += n
                self._reset_streak()
                continue
            retry_after = self.last_retry_after
            if outcome is _Outcome.SERVER_ERROR:
                if self._count_server_error(batch):
                    result = await self._isolate(batch)
                    accepted += result.delivered
                    self.sent += result.delivered
                    self.rejected += result.rejected
                    if result.delivered:
                        self.consecutive_failures = 0
                    self._drop_poison(result.poison)
                    batch, retry_after = result.remaining, result.retry_after
                    self._reset_streak()  # what is left (if anything) counts as a fresh batch
                    if not batch:
                        continue  # everything was delivered, refused or dropped as poison
            else:
                self._reset_streak()
            # FAILED: put the batch back in front (events submitted meanwhile stay behind it).
            self._buffer.extendleft(reversed(batch))
            self._enforce_cap()
            self.consecutive_failures += 1
            wait = retry_after if retry_after is not None else self.backoff(self.consecutive_failures)
            self._next_flush_at = self._clock() + wait
            break
        return accepted

    # -- heartbeat ------------------------------------------------------------------------------------
    async def heartbeat(self, interval: float) -> bool:
        """Say "alive" when nothing was accepted for ``interval`` seconds; True when a heartbeat was accepted.

        Skipped (False) when ``interval`` <= 0, when something was accepted more recently, while the shipper backs off
        (a failed flush or the server's ``Retry-After``), and while events wait in the buffer (the next flush is the
        sign of life; if it cannot go out the shipper is backing off anyway).
        """
        if interval <= 0:
            return False
        now = self._clock()
        if now - self._last_contact < interval or now < self._next_flush_at or now < self._heartbeat_retry_at:
            return False
        if self._buffer:
            return False
        try:
            resp = await self._client.post(HEARTBEAT_PATH)
        except httpx.HTTPError as exc:
            log.warning("heartbeat failed (%s: %s)", type(exc).__name__, exc)
            self.consecutive_failures += 1
            self._next_flush_at = self._clock() + self.backoff(self.consecutive_failures)
            return False
        code = resp.status_code
        if resp.is_success:
            self._last_contact = self._clock()
            self.heartbeats += 1
            return True
        if code in (404, 405):
            log.warning(
                "the server does not know %s (HTTP %d: an older TOKIWA server?); no heartbeats for %d min",
                HEARTBEAT_PATH,
                code,
                int(HEARTBEAT_UNSUPPORTED_RETRY_S // 60),
            )
            self._heartbeat_retry_at = self._clock() + HEARTBEAT_UNSUPPORTED_RETRY_S
            return False
        if code in _BACKPRESSURE:
            wait = self._cap_retry_after(
                parse_retry_after(resp.headers.get("Retry-After"), now=self._wall_clock)
            )
            log.warning(
                "heartbeat throttled: HTTP %d%s", code, "" if wait is None else f", Retry-After {wait:.0f}s"
            )
        else:
            log.warning("heartbeat refused: HTTP %d", code)
            wait = None
        self.consecutive_failures += 1
        self._next_flush_at = self._clock() + (
            wait if wait is not None else self.backoff(self.consecutive_failures)
        )
        return False

    # -- one request ----------------------------------------------------------------------------------
    @staticmethod
    def _payload(events: list[Event]) -> dict[str, list[dict[str, object]]]:
        return {"events": [e.model_dump(mode="json", exclude_none=True) for e in events]}

    def _cap_retry_after(self, value: float | None) -> float | None:
        return None if value is None else min(value, self.retry_after_max)

    async def _attempt(self, payload: dict[str, list[dict[str, object]]], count: int) -> _Attempt:
        try:
            resp = await self._client.post(INGEST_PATH, json=payload)
        except httpx.HTTPError as exc:
            log.warning("ingest failed (%s: %s)", type(exc).__name__, exc)
            return _Attempt(_Outcome.FAILED)
        code = resp.status_code
        if resp.is_success:
            self._last_contact = self._clock()
            return _Attempt(_Outcome.OK, code)
        if code in (400, 413, 422):
            log.error("server rejected a batch of %d events: HTTP %d", count, code)
            return _Attempt(_Outcome.REJECTED, code)
        if code in (401, 403):
            log.error("ingest token rejected (HTTP %d); keeping events buffered", code)
            return _Attempt(_Outcome.FAILED, code)
        if code in _BACKPRESSURE:
            wait = self._cap_retry_after(
                parse_retry_after(resp.headers.get("Retry-After"), now=self._wall_clock)
            )
            log.warning(
                "ingest throttled: HTTP %d%s", code, "" if wait is None else f", Retry-After {wait:.0f}s"
            )
            return _Attempt(_Outcome.FAILED, code, wait)
        log.warning("ingest failed: HTTP %d", code)
        if 500 <= code < 600 and code not in _NOT_CONTENT_5XX:
            return _Attempt(_Outcome.SERVER_ERROR, code)
        return _Attempt(_Outcome.FAILED, code)

    async def _send_with_retry(self, batch: list[Event]) -> _Outcome:
        payload = self._payload(batch)
        self.last_retry_after = None
        all_server_error = True
        for attempt in range(self.max_retries + 1):
            result = await self._attempt(payload, len(batch))
            if result.outcome in (_Outcome.OK, _Outcome.REJECTED):
                return result.outcome
            if result.retry_after is not None:
                # The server named a time: do not retry inside this cycle, wait that long before the next one.
                self.last_retry_after = result.retry_after
                return _Outcome.FAILED
            if result.outcome is not _Outcome.SERVER_ERROR:
                all_server_error = False
                if result.status in (401, 403):
                    return _Outcome.FAILED
            if attempt < self.max_retries:
                await self._sleep(self.backoff(attempt))
        return _Outcome.SERVER_ERROR if all_server_error else _Outcome.FAILED

    # -- poison events (#189 4 B) ---------------------------------------------------------------------
    def _reset_streak(self) -> None:
        self._streak_head, self._streak = None, 0

    def _count_server_error(self, batch: list[Event]) -> bool:
        """Count a flush whose attempts were all HTTP 5xx; True when the batch should now be split.

        The streak belongs to the batch's first event: the front of the buffer moves when the buffer overflows
        (oldest dropped) or a batch is delivered, and then the count starts again."""
        head = batch[0].id
        self._streak = self._streak + 1 if head == self._streak_head else 1
        self._streak_head = head
        return self.poison_after_failures > 0 and self._streak >= self.poison_after_failures

    def _drop_poison(self, events: list[Event]) -> None:
        if not events:
            return
        records = [
            PoisonRecord(
                event_id=e.id,
                kind=str(e.kind),
                dataset=e.dataset,
                size_bytes=len(e.model_dump_json(exclude_none=True).encode("utf-8")),
            )
            for e in events
        ]
        self.poison_dropped += len(records)
        for r in records:
            log.error(
                "dropped event %s (%s/%s, %d bytes): the server kept answering HTTP 5xx for it while accepting "
                "others (content not logged)",
                r.event_id,
                r.kind,
                r.dataset,
                r.size_bytes,
            )
        if self.on_poison is not None:
            try:
                self.on_poison(records)
            except Exception:
                log.exception("poison report callback failed")

    async def _isolate(self, batch: list[Event]) -> _Isolation:
        """Find the event(s) a batch that keeps getting HTTP 5xx fails on; deliver the rest.

        The batch is split in halves, each sent once (no backoff): a half that succeeds is delivered, a half the
        server refuses with 4xx is dropped like any rejected batch, and a half that answers 5xx is split again
        down to single events. Whatever else happens (connection error, timeout, 429/503, 502/504, 401/403) ends
        the pass and everything not yet decided stays buffered: that is a server that is down or throttling,
        not a poison event.

        An isolated event is dropped only with proof that the server is alive and fine with other events:

        * some other part of this batch was accepted in this pass,
        * the lone event is sent once more and still gets a 5xx (a transient 500 must not cost a good event), and
        * afterwards a control request (an already delivered event, sent again; the server skips known ids) is
          accepted, so the confirmation did not happen during an outage.

        A server answering 5xx to everything gives no success: after ISOLATE_MAX_BLIND_FAILURES failures with
        none, the pass stops and drops nothing. Good halves may reach the server out of their original order.
        """
        n = len(batch)
        state = ["pending"] * n  # pending | ok | rejected | suspect | poison
        failed: deque[tuple[int, int]] = deque([(0, n)])  # segments known to fail as a whole
        requests = failures = 0
        delivered_idx: int | None = None
        retry_after: float | None = None
        aborted = False

        async def send(lo: int, hi: int) -> _Attempt:
            nonlocal requests
            requests += 1
            return await self._attempt(self._payload(batch[lo:hi]), hi - lo)

        while failed and not aborted:
            lo, hi = failed.popleft()
            if hi - lo == 1:
                state[lo] = "suspect"
                continue
            mid = (lo + hi) // 2
            halves: list[tuple[int, int]] = []
            for a, b in ((lo, mid), (mid, hi)):
                if requests >= ISOLATE_MAX_REQUESTS:
                    aborted = True
                    break
                res = await send(a, b)
                if res.outcome is _Outcome.OK:
                    state[a:b] = ["ok"] * (b - a)
                    delivered_idx = a
                elif res.outcome is _Outcome.REJECTED:
                    state[a:b] = ["rejected"] * (b - a)
                elif res.outcome is _Outcome.SERVER_ERROR:
                    failures += 1
                    halves.append((a, b))
                else:
                    retry_after = res.retry_after
                    aborted = True
                    break
            if delivered_idx is None and failures >= ISOLATE_MAX_BLIND_FAILURES:
                aborted = True  # nothing was accepted at any level: the server is failing, not one event
            failed.extend(halves)

        # Verify before dropping anything.
        suspects = [i for i, st in enumerate(state) if st == "suspect"]
        if suspects and delivered_idx is not None and not aborted:
            confirmed: list[int] = []
            for i in suspects:
                res = await send(i, i + 1)
                if res.outcome is _Outcome.OK:
                    state[i] = "ok"  # it was a transient 5xx
                elif res.outcome is _Outcome.REJECTED:
                    state[i] = "rejected"
                elif res.outcome is _Outcome.SERVER_ERROR:
                    confirmed.append(i)
                else:
                    retry_after = res.retry_after
                    break  # inconclusive: the suspects stay buffered
            if confirmed and len(confirmed) == sum(1 for st in state if st == "suspect"):
                control = await send(delivered_idx, delivered_idx + 1)
                if control.outcome is _Outcome.OK:
                    for i in confirmed:
                        state[i] = "poison"
                else:
                    retry_after = control.retry_after
                    log.warning("poison candidates kept: the control request failed (server not healthy)")

        out = _Isolation(
            delivered=sum(1 for st in state if st == "ok"),
            rejected=sum(1 for st in state if st == "rejected"),
            poison=[batch[i] for i, st in enumerate(state) if st == "poison"],
            remaining=[batch[i] for i, st in enumerate(state) if st in ("pending", "suspect")],
            retry_after=retry_after,
        )
        log.info(
            "split of a failing batch (%d events, %d requests): %d delivered, %d refused, %d dropped as "
            "poison, %d kept",
            n,
            requests,
            out.delivered,
            out.rejected,
            len(out.poison),
            len(out.remaining),
        )
        return out

    async def aclose(self) -> None:
        await self._client.aclose()
