"""Telemetry ingest for agents / gate / adapters (token auth, scope "ingest").

Event content is client-controlled: a stolen sensor token could otherwise forge any source IP, ``sensor_id``
and dataset and frame an innocent address as an attacker (audit #40). This route therefore:

1. **records provenance on every event**: the server-owned labels ``ingest.token_id`` / ``ingest.token`` name
   the API token that delivered it. Client-sent labels under the ``ingest.`` prefix are dropped first, so
   they cannot be pre-seeded;
2. **enforces the token's binding** when one is configured (``allowed_datasets`` refuses the whole batch with
   403, ``allowed_sensor_ids`` forces ``sensor_id`` and keeps the claimed value in
   ``ingest.claimed_sensor_id``). Tokens without a binding behave as before (backwards compatible);
3. **marks gate-only telemetry from non-gate tokens as low trust** (``ingest.trust=low``): ``gate.*`` /
   ``deception.*`` datasets and DECEPTION events are produced by TOKIWA Gate, which holds a ``gate``-scoped
   token. Marking (not rejecting) is the default because the lab simulator and ``scripts/seed_demo.py`` replay
   ``gate.http`` traffic with ingest-only tokens; bind production tokens with ``allowed_datasets`` to refuse.
4. **clamps future timestamps** (audit #19): an event dated more than ``detection.max_future_skew_seconds``
   ahead of the server clock gets the ingest time instead, the tag ``clock_skew`` and its original timestamp in
   ``ingest.original_timestamp`` (rate-limited audit entry ``ingest.clock_skew`` per token). Past-dated events
   (late delivery, re-sent backlog) are not changed.
5. **can say "not now"**: ``server.ingest_events_per_second`` / ``ingest_bytes_per_second`` (default off) refuse a
   token that exceeds its rate with 429 + ``Retry-After`` (#231), and a database that cannot take the write
   (full disk, lock timeout, lost connection) is answered with 503 + ``Retry-After`` instead of a 500 (#171). The
   shippers keep the events and wait.
6. **reserves the ``tokiwa.`` dataset prefix** for TOKIWA's own telemetry (audit #79): no token, whatever its scope or
   binding, may send it. Self-monitoring raises its ``system.*`` alerts directly (not through events), so nothing
   legitimate uses the prefix today; refusing it keeps a future internal dataset from being forged from outside.
   Answered with 422 (the shippers drop such a batch; 401 / 403 would make them keep and retry it forever).
7. **``POST /heartbeat``**: an agent with nothing to send says "alive" with an empty request (204). It only moves the
   token's ``last_used``, which is what ``system.sensor_silent`` reads; the body is ignored, never stored and capped.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime
from fnmatch import fnmatchcase

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import update

from tokiwa.api.deps import IngestToken
from tokiwa.audit import record_audit
from tokiwa.config import get_settings
from tokiwa.db.models.core import ApiTokenRow
from tokiwa.db.session import session_scope
from tokiwa.pipeline.service import process_events
from tokiwa.respond import token_monitor
from tokiwa.retention import ingest_guard
from tokiwa.schemas.events import Event, EventKind, IngestBatch, IngestResult
from tokiwa.schemas.system import ApiToken, ApiTokenScope
from tokiwa.selfmon import counters
from tokiwa.util import ensure_utc, utcnow

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])

RESERVED_LABEL_PREFIX = "ingest."
LABEL_TOKEN_ID = "ingest.token_id"
LABEL_TOKEN_NAME = "ingest.token"
LABEL_TRUST = "ingest.trust"
LABEL_CLAIMED_SENSOR = "ingest.claimed_sensor_id"
TRUST_LOW = "low"
GATE_ONLY_DATASET_PREFIXES = ("gate.", "deception.")
RESERVED_DATASET_PREFIXES = ("tokiwa.",)  # TOKIWA's own telemetry: refused from every token (audit #79)
HEARTBEAT_MAX_BODY_BYTES = 1024
LABEL_ORIGINAL_TS = "ingest.original_timestamp"
CLOCK_SKEW_TAG = "clock_skew"
CLOCK_SKEW_AUDIT_INTERVAL_S = 600.0
_last_skew_audit: dict[str, float] = {}  # token id -> monotonic time of the last audit entry
_last_limit_log: dict[str, float] = {}  # token id -> monotonic time of the last "rate limited" log line
RATE_LIMIT_LOG_INTERVAL_S = 60.0
ALIVE_TOUCH_INTERVAL_S = 60.0
_last_alive_touch: dict[str, float] = {}  # token id -> monotonic time of the last last_used refresh for a 429


def dataset_allowed(dataset: str, patterns: list[str]) -> bool:
    return any(fnmatchcase(dataset, p) for p in patterns)


def is_gate_only(event: Event) -> bool:
    """Telemetry that only TOKIWA Gate (a ``gate``-scoped token) legitimately produces."""
    return event.kind == EventKind.DECEPTION or event.dataset.startswith(GATE_ONLY_DATASET_PREFIXES)


# The agent's / Gate's own health report (audit #131 sensors/logtail.py, #55 gate/shipper.py) accompanies whatever a
# token is bound to; refusing it would refuse the whole batch and stall the sender's shipper behind it.
ALWAYS_ALLOWED_DATASETS = frozenset({"agent.health", "gate.health"})


def check_reserved(events: list[Event]) -> None:
    """Refuse the whole batch (422) when any event uses a dataset reserved for TOKIWA itself."""
    for e in events:
        if e.dataset.lower().startswith(RESERVED_DATASET_PREFIXES):
            counters.inc(counters.INGEST_BATCHES_RESERVED)
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                f"dataset {e.dataset[:64]!r} is reserved for TOKIWA's own telemetry",
            )


def check_binding(events: list[Event], token: ApiToken) -> None:
    """Refuse the batch (403) when a bound token sends a dataset outside ``allowed_datasets``."""
    if not token.allowed_datasets:
        return
    for e in events:
        if e.dataset in ALWAYS_ALLOWED_DATASETS:
            continue
        if not dataset_allowed(e.dataset, token.allowed_datasets):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"token is not allowed to send dataset {e.dataset[:64]!r}",
            )


def stamp_provenance(event: Event, token: ApiToken) -> None:
    labels = {k: v for k, v in event.labels.items() if not k.startswith(RESERVED_LABEL_PREFIX)}
    labels[LABEL_TOKEN_ID] = token.id
    labels[LABEL_TOKEN_NAME] = token.name
    allowed = token.allowed_sensor_ids
    if allowed:
        if event.sensor_id not in allowed:
            if event.sensor_id:
                labels[LABEL_CLAIMED_SENSOR] = event.sensor_id[:128]
            event.sensor_id = allowed[0]
    elif not event.sensor_id:
        event.sensor_id = f"token:{token.name}"
    if ApiTokenScope.GATE.value not in token.scopes and is_gate_only(event):
        labels[LABEL_TRUST] = TRUST_LOW
    event.labels = labels


def clamp_future_timestamp(event: Event, now: datetime, max_skew_s: float) -> float | None:
    """Replace a timestamp more than ``max_skew_s`` ahead of ``now`` with ``now``; return the lead if clamped.

    Why: one event dated far ahead dragged the session tracker's clock forward and expired every live session on
    each flush, which silently stopped AI attribution (audit #19); a sensor with a fast clock also mis-orders its
    events against everyone else's. Runs after :func:`stamp_provenance` (which drops client ``ingest.*`` labels),
    so the original value kept here is server-owned and cannot be pre-seeded. Past-dated events are left alone.
    """
    ts = ensure_utc(
        event.timestamp
    )  # naive timestamps are read as UTC (comparing naive vs aware would raise)
    lead = (ts - now).total_seconds()
    if lead <= max_skew_s:
        return None
    event.labels[LABEL_ORIGINAL_TS] = ts.isoformat()
    if CLOCK_SKEW_TAG not in event.tags:
        event.tags.append(CLOCK_SKEW_TAG)
    event.timestamp = now
    return lead


async def _report_clock_skew(token: ApiToken, clamped: list[tuple[Event, float]]) -> None:
    """Log every clamped batch; write an audit entry at most once per token per interval (never fails ingest)."""
    lead = max(x for _, x in clamped)
    sensors = sorted({e.sensor_id or "-" for e, _ in clamped})[:8]
    log.warning(
        "ingest: clamped %d future-dated event(s) from token %s (max lead %.0fs, sensors %s)",
        len(clamped),
        token.name,
        lead,
        sensors,
    )
    now_mono = time.monotonic()
    last = _last_skew_audit.get(token.id)
    if last is not None and now_mono - last < CLOCK_SKEW_AUDIT_INTERVAL_S:
        return
    _last_skew_audit[token.id] = now_mono
    try:
        await record_audit(
            f"token:{token.name}",
            "ingest.clock_skew",
            token.id,
            {"events": len(clamped), "max_lead_seconds": round(lead), "sensor_ids": sensors},
        )
    except Exception:
        log.exception("failed to record the clock-skew audit entry")


def _check_rate_limit(token: ApiToken, events: int, nbytes: int) -> None:
    server = get_settings().server
    wait = ingest_guard.limiter.check(token.id, events=events, nbytes=nbytes, cfg=server)
    if wait is None:
        return
    now = time.monotonic()
    if now - _last_limit_log.get(token.id, -RATE_LIMIT_LOG_INTERVAL_S) >= RATE_LIMIT_LOG_INTERVAL_S:
        _last_limit_log[token.id] = now
        log.warning(
            "ingest: token %s is over its rate limit (%s events/s, %s bytes/s); asked to retry in %ds",
            token.name,
            server.ingest_events_per_second or "unlimited",
            server.ingest_bytes_per_second or "unlimited",
            wait,
        )
    raise HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "ingest rate limit exceeded for this token; keep the events and retry after the given time",
        headers={"Retry-After": str(wait)},
    )


@router.post("/events", response_model=IngestResult)
async def ingest_events(batch: IngestBatch, token: IngestToken, request: Request) -> IngestResult:
    check_reserved(batch.events)
    check_binding(batch.events, token)
    server = get_settings().server
    if server.ingest_events_per_second > 0 or server.ingest_bytes_per_second > 0:
        try:
            _check_rate_limit(
                token, len(batch.events), len(await request.body())
            )  # body: cached by FastAPI's parsing
        except HTTPException:
            counters.inc(counters.INGEST_BATCHES_THROTTLED)
            await _note_alive(token)  # the sender is alive and being slowed down by us: not a silent sensor
            raise
    now = utcnow()
    max_skew = get_settings().detection.max_future_skew_seconds
    clamped: list[tuple[Event, float]] = []
    for e in batch.events:
        stamp_provenance(e, token)
        lead = clamp_future_timestamp(e, now, max_skew)
        if lead is not None:
            clamped.append((e, lead))
    if clamped:
        await _report_clock_skew(token, clamped)
    token_monitor.record(  # audit #40 (4): a token that suddenly behaves unlike itself is raised as an alert
        token.id,
        token.name,
        token.scopes,
        events=len(batch.events),
        datasets={e.dataset for e in batch.events},
        sensor_ids={e.sensor_id for e in batch.events},
    )
    try:
        result = await process_events(batch.events)
    except Exception as exc:
        if not ingest_guard.is_storage_error(exc):
            raise
        ingest_guard.record(False)
        counters.inc(counters.INGEST_BATCHES_STORAGE_ERROR)
        retry_after = server.ingest_retry_after_seconds
        log.error(
            "ingest: storage unavailable (%s); answering 503, Retry-After %ds (token %s, %d events)",
            type(exc).__name__,
            retry_after,
            token.name,
            len(batch.events),
        )
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "storage temporarily unavailable; keep the events and retry later",
            headers={"Retry-After": str(retry_after)},
        ) from None
    ingest_guard.record(True)
    counters.inc(counters.INGEST_BATCHES_ACCEPTED)
    counters.inc(counters.INGEST_EVENTS_ACCEPTED, result.accepted)
    counters.inc(counters.INGEST_EVENTS_DUPLICATE, result.duplicates)
    return result


async def _note_alive(token: ApiToken) -> None:
    """Move ``last_used`` for a request the server refuses with 429.

    ``last_used`` is set in the auth dependency's transaction, which is rolled back when the route raises: without
    this a sender that is rate limited for a long time would look silent to ``system.sensor_silent``. At most one
    write per token per ``ALIVE_TOUCH_INTERVAL_S`` (per worker; it only saves writes, it decides nothing), because
    the server is shedding load when this runs. Deliberately *not* done for the 503 below: that path includes SQLite
    lock timeouts, and a second write waiting for the same lock would turn "503 + Retry-After" (#171) into a client
    timeout. A 503 may therefore leave ``last_used`` as it was (documented). Best effort, never raises.
    """
    now = time.monotonic()
    if now - _last_alive_touch.get(token.id, -ALIVE_TOUCH_INTERVAL_S) < ALIVE_TOUCH_INTERVAL_S:
        return
    _last_alive_touch[token.id] = now
    if len(_last_alive_touch) > 4096:  # bounded: forget the oldest half
        for k in sorted(_last_alive_touch, key=_last_alive_touch.__getitem__)[:2048]:
            del _last_alive_touch[k]
    try:
        async with session_scope() as session:
            await session.execute(
                update(ApiTokenRow)
                .where(ApiTokenRow.id == token.id)
                .values(last_used=utcnow())
                .execution_options(synchronize_session=False)
            )
    except Exception:
        log.debug("could not refresh last_used of token %s", token.name, exc_info=True)


@router.post("/heartbeat", status_code=status.HTTP_204_NO_CONTENT)
async def heartbeat(token: IngestToken, request: Request) -> Response:
    """ "I am alive" from an agent with nothing else to send. The body (if any) is read up to a small cap and ignored.

    The authentication dependency has already moved ``last_used`` (and ``last_used_ip``); that is the whole effect.
    Not counted in the ingest failure statistics, not rate limited (it writes one row that every request writes).
    """
    seen = 0
    async for chunk in request.stream():
        seen += len(chunk)
        if seen > HEARTBEAT_MAX_BODY_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "heartbeat body must be empty or tiny")
    counters.inc(counters.INGEST_HEARTBEATS)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
