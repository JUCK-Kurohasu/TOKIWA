"""In-process ledger behind the LLM audit log and the daily budget (audit #78).

Why this exists: the daily budget is the sum of ``llm_calls.cost_usd`` over the last 24 hours, and the audit row is
written *after* the provider answered. When that write failed (SQLite ``database is locked`` under concurrent
writers was reproduced) the gateway logged and moved on: the call had been paid for, but its cost was in no table,
so the budget under-counted and the audit trail had a hole.

What this module does:

* **Buffer** - a row that could not be written goes into a bounded in-memory buffer and is retried in the
  background with exponential backoff (``llm.audit_retry_base_seconds`` doubling, capped at
  :data:`MAX_BACKOFF_SECONDS`, at most ``llm.audit_retry_attempts`` retries per row).
* **Count what is not in the database** - the budget check uses ``DB sum + unwritten cost``. Unwritten cost is the
  cost of rows still in the buffer plus the cost of rows that were given up on (buffer full / retries exhausted),
  the latter kept in 5-minute buckets so memory stays bounded however long the outage lasts.
* **Count and expose** - how many rows are pending and how many were dropped (:meth:`AuditLedger.stats`), and the
  whole budget state in one call (:class:`BudgetStatus`, ``LLMGateway.budget_status``) for notifications.

Limits you should know about (all tunable under ``llm.*``): the buffer lives in this process only, so a crash or
restart loses the rows that are still pending (their cost is then missing from the budget too - a restart cannot
be helped without writing somewhere else); a row given up on is gone from the audit log for good (only its cost
is remembered, until it is 24 hours old, in this process). The 5-minute buckets round a dropped row's cost
*up* to the bucket end, i.e. it counts for up to 5 minutes longer than 24 hours (fail-closed).
PostgreSQL is the recommended database for production (docs/deploy.md section 7): it does not serialise writers
the way SQLite does, so this path is rarely taken there.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError

from tokiwa.bus import bus
from tokiwa.db.models.llm import LLMCallRow
from tokiwa.db.session import session_scope
from tokiwa.runtime import on_shutdown
from tokiwa.schemas.system import LLMCall
from tokiwa.util import ensure_utc, utcnow

log = logging.getLogger(__name__)

WINDOW = timedelta(hours=24)
BUCKET_SECONDS = 300
MAX_BACKOFF_SECONDS = 300.0
# A retry pass stops after this many failures in a row: a database that is down must not make one pass wait out the
# connection timeout (30 s on SQLite) once per buffered row.
_MAX_CONSECUTIVE_FAILURES = 3
_SHUTDOWN_FLUSH_SECONDS = 15.0


class BudgetStatus(BaseModel):
    """The daily LLM budget in one object (the input for 80 % / 100 % notifications; this module sends none).

    ``spent_usd`` = ``db_spent_usd`` + ``unwritten_usd`` over the last 24 hours. When the database could not be read
    (``db_ok`` False) ``db_spent_usd`` is 0 and ``spent_usd`` is what this process has spent itself in that window
    (it does not know other processes' spending).
    """

    budget_usd: float
    spent_usd: float
    db_spent_usd: float
    unwritten_usd: float
    # spent / budget; None when no budget applies (``llm.daily_budget_usd`` <= 0, or the mock provider).
    ratio: float | None
    # False when the budget is not enforced (budget <= 0, mock provider).
    enforced: bool
    exceeded: bool
    db_ok: bool = True
    # Audit rows waiting for a retry / given up on since this process started / given up on and still counting
    # against the budget (last 24 h) / written by a retry after the first attempt failed.
    pending_audit_rows: int = 0
    dropped_audit_rows: int = 0
    dropped_cost_usd: float = 0.0
    recovered_audit_rows: int = 0


class AuditStats(BaseModel):
    pending: int
    pending_cost_usd: float
    dropped_total: int
    dropped_cost_usd: float  # still inside the 24 h window
    recovered_total: int
    buffer_max: int


@dataclass(frozen=True)
class LedgerConfig:
    buffer_max: int = 500
    retry_attempts: int = 10
    retry_base_seconds: float = 2.0


class _Buckets:
    """Cost summed per 5-minute bucket: bounded (about 290 entries) however many calls are recorded."""

    def __init__(self) -> None:
        self._b: dict[int, float] = {}

    def add(self, ts: datetime, cost: float) -> None:
        if cost <= 0:
            return
        key = int(ensure_utc(ts).timestamp() // BUCKET_SECONDS)
        self._b[key] = self._b.get(key, 0.0) + cost

    def total(self, since: datetime) -> float:
        floor = since.timestamp()
        keys = [k for k in self._b if (k + 1) * BUCKET_SECONDS > floor]
        for k in [k for k in self._b if k not in keys]:
            del self._b[k]
        return sum(self._b[k] for k in keys)

    def clear(self) -> None:
        self._b.clear()


@dataclass
class _Pending:
    values: dict[str, Any]
    cost: float
    created_at: datetime
    attempts: int = 0  # retries made so far (the first, failed write is not counted)
    next_at: float = 0.0  # time.monotonic()
    writing: bool = False

    @property
    def id(self) -> str:
        return str(self.values["id"])


@dataclass
class AuditLedger:
    config: LedgerConfig = field(default_factory=LedgerConfig)
    _pending: deque[_Pending] = field(default_factory=deque)
    _lost: _Buckets = field(default_factory=_Buckets)
    _spent: _Buckets = field(default_factory=_Buckets)
    _dropped_total: int = 0
    _recovered_total: int = 0
    _task: asyncio.Task[None] | None = None
    _lock: asyncio.Lock | None = None

    # -- accounting -------------------------------------------------------------------------------------------

    def record_spend(self, created_at: datetime, cost: float) -> None:
        """Every cost this process incurs, written or not: the fallback when the database cannot be read."""
        self._spent.add(created_at, cost)

    def process_spent_usd(self, since: datetime | None = None) -> float:
        return self._spent.total(since or utcnow() - WINDOW)

    def unwritten_usd(self, since: datetime | None = None) -> float:
        """Cost that is in no ``llm_calls`` row (yet): buffered rows (inside the window) + rows given up on."""
        since = since or utcnow() - WINDOW
        buffered = sum(e.cost for e in self._pending if ensure_utc(e.created_at) >= since)
        return buffered + self._lost.total(since)

    def stats(self) -> AuditStats:
        since = utcnow() - WINDOW
        return AuditStats(
            pending=len(self._pending),
            pending_cost_usd=round(sum(e.cost for e in self._pending), 6),
            dropped_total=self._dropped_total,
            dropped_cost_usd=round(self._lost.total(since), 6),
            recovered_total=self._recovered_total,
            buffer_max=self.config.buffer_max,
        )

    # -- writing ----------------------------------------------------------------------------------------------

    async def write(self, values: dict[str, Any], *, config: LedgerConfig | None = None) -> LLMCallRow:
        """Write one audit row now; on failure buffer it for a retry. Never raises."""
        if config is not None:
            self.config = config
        try:
            row = await _insert(values)
        except Exception as exc:
            log.exception("failed to write LLM audit record %s; buffering it for a retry", values.get("id"))
            self._buffer(
                _Pending(
                    values=values,
                    cost=float(values.get("cost_usd") or 0.0),
                    created_at=values["created_at"],
                    next_at=time.monotonic() + self._backoff(0),
                ),
                exc,
            )
            return LLMCallRow(**values)
        await _publish(row)
        return row

    def _backoff(self, attempts: int) -> float:
        return min(MAX_BACKOFF_SECONDS, self.config.retry_base_seconds * (2**attempts))

    def _buffer(self, entry: _Pending, exc: BaseException) -> None:
        if len(self._pending) >= self.config.buffer_max:
            victim = next((e for e in self._pending if not e.writing), None)
            if (
                victim is None
            ):  # only the row being written is in the buffer: nothing to give up on but the new one
                self._drop(entry, "buffer full")
                return
            self._pending.remove(victim)
            self._drop(victim, "buffer full")
        self._pending.append(entry)
        log.warning(
            "LLM audit buffer: %d pending (%s: %s)", len(self._pending), type(exc).__name__, str(exc)[:200]
        )
        self._ensure_task()

    def _drop(self, entry: _Pending, why: str) -> None:
        self._dropped_total += 1
        self._lost.add(entry.created_at, entry.cost)
        # Ids and cost only: the row's prompt / response text is not logged.
        log.error(
            "LLM audit row %s dropped (%s); its cost of $%.6f still counts against the daily budget in this process",
            entry.id,
            why,
            entry.cost,
        )

    # -- retry ------------------------------------------------------------------------------------------------

    def _ensure_task(self) -> None:
        if self._task is not None and not self._task.done():
            return
        try:
            self._task = asyncio.get_running_loop().create_task(self._run(), name="llm-audit-retry")
        except RuntimeError:  # no running loop (never from the async write path)
            self._task = None

    async def _run(self) -> None:
        while self._pending:
            delay = max(0.0, min(e.next_at for e in self._pending) - time.monotonic())
            await asyncio.sleep(delay)
            await self.retry(force=False)
        self._task = None

    async def retry(self, *, force: bool = True) -> int:
        """Try the buffered rows. ``force`` ignores the backoff schedule (tests, shutdown). Returns rows written."""
        if self._lock is None:
            self._lock = asyncio.Lock()
        written = 0
        async with self._lock:
            now = time.monotonic()
            due = [e for e in list(self._pending) if force or e.next_at <= now]
            failures = 0
            for i, entry in enumerate(due):
                if entry not in self._pending:  # dropped meanwhile
                    continue
                entry.writing = True
                try:
                    row = await _insert(entry.values)
                except Exception as exc:
                    entry.writing = False
                    failures += 1
                    entry.attempts += 1
                    if entry.attempts >= self.config.retry_attempts:
                        with contextlib.suppress(ValueError):
                            self._pending.remove(entry)
                        self._drop(entry, f"{entry.attempts} retries failed")
                    else:
                        entry.next_at = time.monotonic() + self._backoff(entry.attempts)
                        log.warning(
                            "LLM audit row %s: retry %d/%d failed (%s: %s)",
                            entry.id,
                            entry.attempts,
                            self.config.retry_attempts,
                            type(exc).__name__,
                            str(exc)[:200],
                        )
                    if failures >= _MAX_CONSECUTIVE_FAILURES:
                        for rest in due[i + 1 :]:  # untried: look again after one base delay, no attempt used
                            rest.next_at = time.monotonic() + self._backoff(0)
                        break
                    continue
                entry.writing = False
                failures = 0
                with contextlib.suppress(ValueError):
                    self._pending.remove(entry)
                self._recovered_total += 1
                written += 1
                await _publish(row)
        return written

    async def flush(self, *, timeout: float = _SHUTDOWN_FLUSH_SECONDS) -> None:
        """Last attempt at shutdown: one forced pass, bounded in time."""
        if not self._pending:
            return
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self.retry(force=True), timeout)
        if self._pending:
            log.error(
                "%d LLM audit row(s) could not be written before shutdown and are lost "
                "(cost $%.6f; they count against the budget only until this process exits)",
                len(self._pending),
                sum(e.cost for e in self._pending),
            )

    def reset(self) -> None:
        """Forget everything and stop the retry task (tests, ``set_gateway(None)``)."""
        task, self._task = self._task, None
        if task is not None and not task.done():
            with contextlib.suppress(RuntimeError):  # its event loop may already be closed
                task.cancel()
        self._pending.clear()
        self._lost.clear()
        self._spent.clear()
        self._dropped_total = 0
        self._recovered_total = 0
        self._lock = None
        self.config = LedgerConfig()


async def _insert(values: dict[str, Any]) -> LLMCallRow:
    row = LLMCallRow(**values)
    try:
        async with session_scope() as session:
            session.add(row)
    except IntegrityError:
        # A commit that raised after the database had accepted it: the row exists, so this attempt is a success.
        async with session_scope() as session:
            if await session.get(LLMCallRow, values["id"]) is not None:
                return row
        raise
    return row


async def _publish(row: LLMCallRow) -> None:
    try:
        await bus.publish("llm.call", LLMCall.model_validate(row))
    except Exception:
        log.exception("failed to publish llm.call")


_ledger = AuditLedger()


def get_ledger() -> AuditLedger:
    return _ledger


def reset_ledger() -> None:
    _ledger.reset()


@on_shutdown
async def _flush_audit_buffer() -> None:
    await _ledger.flush()
