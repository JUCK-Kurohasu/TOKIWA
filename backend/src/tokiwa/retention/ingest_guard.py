"""Ingest protection: failure statistics for readiness (#171) and the per-token rate limit (#231).

Both are in-memory and per worker process (like :mod:`tokiwa.respond.token_monitor`): with several workers each one
has its own numbers and its own buckets.

**Failure statistics**: ``record(ok)`` per ingest request that reached storage; ``/health/ready`` reads the failure
ratio of the last ``retention.ready_ingest_window_seconds``.

**Rate limit** (``server.ingest_events_per_second`` / ``ingest_bytes_per_second``, both 0 = off): a token bucket per
API token for events and one for bytes, each holding ``rate * server.ingest_burst_seconds``. A request is admitted
while neither bucket is in debt, and then takes its size out of both - which may leave them negative. Why debt and
not "refuse if the batch does not fit": one batch can be 5,000 events / 32 MiB, bigger than any sensible burst, and
a sender that is told "no" for a batch that can never fit retries it for ever. With debt every batch passes
eventually, the average stays at the rate, and ``Retry-After`` is the time until the debt is repaid.
"""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass

from sqlalchemy.exc import DataError, DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from tokiwa.config import ServerSettings

MAX_TRACKED_TOKENS = 4096


def is_storage_error(exc: BaseException) -> bool:
    """The database could not take the write for reasons that are not about the data: a full disk, a lock timeout, a
    lost connection, a read-only database, an exhausted connection pool. Worth a 503 + Retry-After (the sender keeps
    its events and retries); a constraint or data error is about one row and is not (#25 keeps isolating those).
    """
    if isinstance(exc, PoolTimeoutError):
        return True
    return isinstance(exc, DBAPIError) and not isinstance(exc, IntegrityError | DataError | ProgrammingError)


# ---------------------------------------------------------------------------------------------------------
# Failure statistics
# ---------------------------------------------------------------------------------------------------------
_outcomes: deque[tuple[float, bool]] = deque()
_MAX_OUTCOMES = 50_000


def record(ok: bool) -> None:
    now = time.monotonic()
    _outcomes.append((now, ok))
    while len(_outcomes) > _MAX_OUTCOMES:
        _outcomes.popleft()


def window_stats(window_seconds: float) -> tuple[int, int]:
    """(requests, failures) within the last ``window_seconds``."""
    cutoff = time.monotonic() - window_seconds
    total = failed = 0
    for ts, ok in reversed(_outcomes):
        if ts < cutoff:
            break
        total += 1
        failed += 0 if ok else 1
    return total, failed


def reset_stats() -> None:
    _outcomes.clear()


# ---------------------------------------------------------------------------------------------------------
# Rate limit
# ---------------------------------------------------------------------------------------------------------
@dataclass
class _Bucket:
    level: float
    updated: float


class _Limiter:
    def __init__(self) -> None:
        self._events: dict[str, _Bucket] = {}
        self._bytes: dict[str, _Bucket] = {}

    @staticmethod
    def _refill(buckets: dict[str, _Bucket], key: str, rate: float, cap: float, now: float) -> _Bucket:
        b = buckets.get(key)
        if b is None:
            b = buckets[key] = _Bucket(level=cap, updated=now)
        else:
            b.level = min(cap, b.level + (now - b.updated) * rate)
            b.updated = now
        return b

    def _trim(self, now: float) -> None:
        if len(self._events) + len(self._bytes) <= MAX_TRACKED_TOKENS:
            return
        for buckets in (self._events, self._bytes):
            for key in [k for k, b in buckets.items() if b.level >= 0 and now - b.updated > 600]:
                del buckets[key]

    def check(
        self, key: str, *, events: int, nbytes: int, cfg: ServerSettings, now: float | None = None
    ) -> int | None:
        """Admit (``None``, buckets charged) or refuse (seconds to wait)."""
        er = cfg.ingest_events_per_second
        br = float(cfg.ingest_bytes_per_second)
        if er <= 0 and br <= 0:
            return None
        now = time.monotonic() if now is None else now
        burst = cfg.ingest_burst_seconds
        wait = 0.0
        eb = bb = None
        if er > 0:
            eb = self._refill(self._events, key, er, er * burst, now)
            if eb.level < 0:
                wait = max(wait, -eb.level / er)
        if br > 0:
            bb = self._refill(self._bytes, key, br, br * burst, now)
            if bb.level < 0:
                wait = max(wait, -bb.level / br)
        if wait > 0:
            return max(1, math.ceil(wait))
        if eb is not None:
            eb.level -= events
        if bb is not None:
            bb.level -= nbytes
        self._trim(now)
        return None

    def reset(self) -> None:
        self._events.clear()
        self._bytes.clear()


limiter = _Limiter()
