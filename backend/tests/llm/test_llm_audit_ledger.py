"""Audit-write failures must not make the daily budget under-count (audit #78).

The failure is injected at the audit write only (``tokiwa.llm.audit_ledger.session_scope``), the way a SQLite
``database is locked`` hit the writer while reads kept working.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Iterator
from typing import Any, ClassVar

import pytest
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from tokiwa.config import Settings
from tokiwa.db.models.llm import LLMCallRow
from tokiwa.db.session import session_scope
from tokiwa.llm import audit_ledger
from tokiwa.llm import gateway as gw_module
from tokiwa.llm.base import (
    ChatTurn,
    LLMProvider,
    LLMPurpose,
    LLMTier,
    LLMUsage,
    ProviderResponse,
    StructuredRequest,
)
from tokiwa.llm.gateway import BudgetExceededError, LLMGateway
from tokiwa.schemas.system import LLMCallStatus

pytestmark = pytest.mark.usefixtures("db")


class Out(BaseModel):
    ok: bool


class RecordingProvider(LLMProvider):
    """A non-mock provider (so the budget applies) that bills 1000 in / 100 out tokens per call."""

    name: ClassVar[str] = "anthropic"

    def __init__(self) -> None:
        self.calls = 0

    def available(self) -> bool:
        return True

    async def complete_structured(self, **kw: Any) -> ProviderResponse:  # type: ignore[override]
        self.calls += 1
        return ProviderResponse(
            model=kw["model"],
            text='{"ok": true}',
            parsed={"ok": True},
            usage=LLMUsage(input_tokens=1000, output_tokens=100),
            stop_reason="end_turn",
        )

    async def chat(self, **kw: Any) -> ChatTurn:  # type: ignore[override]
        self.calls += 1
        return ChatTurn(
            model=kw["model"],
            text="hi",
            raw_content=[{"type": "text", "text": "hi"}],
            usage=LLMUsage(input_tokens=1000, output_tokens=100),
            stop_reason="end_turn",
        )


def _req() -> StructuredRequest:
    return StructuredRequest(
        purpose=LLMPurpose.TRIAGE, tier=LLMTier.DEEP, system="sys", user="u", prompt_version="triage@1"
    )


def _gateway(settings: Settings, **llm: Any) -> LLMGateway:
    # A long first retry delay: the background task must not race the test's explicit flushes.
    llm.setdefault("audit_retry_base_seconds", 3600.0)
    merged = settings.model_copy(update={"llm": settings.llm.model_copy(update=llm)})
    return LLMGateway(provider=RecordingProvider(), settings=merged)


class _Outage:
    """Makes the audit write fail while ``down`` is True; counts the attempts."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.down = True
        self.attempts = 0
        real = audit_ledger.session_scope

        def scope() -> Any:
            self.attempts += 1
            if self.down:
                raise OperationalError("INSERT INTO llm_calls ...", {}, Exception("database is locked"))
            return real()

        monkeypatch.setattr(audit_ledger, "session_scope", scope)


@pytest.fixture
def outage(monkeypatch: pytest.MonkeyPatch) -> _Outage:
    return _Outage(monkeypatch)


@pytest.fixture(autouse=True)
async def _clean_ledger() -> AsyncIterator[None]:
    audit_ledger.reset_ledger()
    yield
    audit_ledger.reset_ledger()
    await asyncio.sleep(0)  # let a cancelled retry task finish


async def _db_rows() -> list[LLMCallRow]:
    async with session_scope() as session:
        return list((await session.execute(select(LLMCallRow))).scalars())


async def _one_call_cost(settings: Settings) -> float:
    """What one RecordingProvider call costs (from a throwaway gateway that writes normally)."""
    res = await _gateway(settings).structured(_req(), Out)
    assert res.cost_usd > 0
    audit_ledger.reset_ledger()
    async with session_scope() as session:
        for row in (await session.execute(select(LLMCallRow))).scalars():
            await session.delete(row)
    return res.cost_usd


async def test_failed_audit_write_still_counts_against_the_budget(
    settings: Settings, outage: _Outage
) -> None:
    outage.down = False
    cost = await _one_call_cost(settings)
    outage.down = True
    gw = _gateway(settings, daily_budget_usd=cost * 0.9)

    first = await gw.structured(_req(), Out)
    assert first.status == LLMCallStatus.OK
    assert await _db_rows() == []  # the audit row really did not reach the database
    assert await gw.spent_today_usd() == pytest.approx(cost)  # ... but its cost is in the budget

    with pytest.raises(BudgetExceededError):
        await gw.check_budget()
    second = await gw.structured(_req(), Out)  # the provider is not called again
    assert second.status == LLMCallStatus.BUDGET_EXCEEDED
    assert gw.provider.calls == 1  # type: ignore[attr-defined]


async def test_budget_status_reports_amounts_ratio_and_pending_rows(
    settings: Settings, outage: _Outage
) -> None:
    outage.down = False
    cost = await _one_call_cost(settings)
    outage.down = True
    gw = _gateway(settings, daily_budget_usd=cost * 4)
    await gw.structured(_req(), Out)
    await gw.structured(_req(), Out)

    status = await gw.budget_status()
    assert status.budget_usd == pytest.approx(cost * 4)
    assert status.db_spent_usd == 0.0
    assert status.unwritten_usd == pytest.approx(cost * 2)
    assert status.spent_usd == pytest.approx(cost * 2)
    assert status.ratio == pytest.approx(0.5, abs=1e-4)
    assert status.enforced and not status.exceeded and status.db_ok
    assert status.pending_audit_rows == 2
    assert status.dropped_audit_rows == 0

    gw_module.set_gateway(gw)
    assert (await gw_module.budget_status()).pending_audit_rows == 2  # the module-level function used by L5b


async def test_retry_writes_the_row_without_double_counting(settings: Settings, outage: _Outage) -> None:
    outage.down = False
    cost = await _one_call_cost(settings)
    outage.down = True
    gw = _gateway(settings, daily_budget_usd=100.0)
    res = await gw.structured(_req(), Out)
    assert gw.audit_stats().pending == 1

    assert await gw.flush_audit() == 0  # still down: nothing written, row kept
    assert gw.audit_stats().pending == 1

    outage.down = False
    assert await gw.flush_audit() == 1
    rows = await _db_rows()
    assert [r.id for r in rows] == [res.call_id]
    assert rows[0].cost_usd == pytest.approx(cost)

    status = await gw.budget_status()
    assert status.pending_audit_rows == 0
    assert status.recovered_audit_rows == 1
    assert status.unwritten_usd == 0.0
    assert status.spent_usd == pytest.approx(cost)  # now from the database only, not twice


async def test_background_retry_backs_off_exponentially_and_recovers(
    settings: Settings, outage: _Outage
) -> None:
    gw = _gateway(settings, audit_retry_base_seconds=0.02, audit_retry_attempts=20)
    res = await gw.structured(_req(), Out)
    assert gw.audit_stats().pending == 1
    first_attempts = outage.attempts
    await asyncio.sleep(0.5)
    assert outage.attempts > first_attempts  # the background task retried by itself
    assert outage.attempts - first_attempts < 10  # ... with growing delays (0.02, 0.04, 0.08, 0.16, ...)

    outage.down = False
    for _ in range(100):
        if gw.audit_stats().pending == 0:
            break
        await asyncio.sleep(0.05)
    assert gw.audit_stats().pending == 0
    assert [r.id for r in await _db_rows()] == [res.call_id]


async def test_buffer_limit_drops_oldest_and_counts_them(settings: Settings, outage: _Outage) -> None:
    outage.down = False
    cost = await _one_call_cost(settings)
    outage.down = True
    gw = _gateway(settings, audit_buffer_max=2, daily_budget_usd=100.0)
    results = [await gw.structured(_req(), Out) for _ in range(4)]

    stats = gw.audit_stats()
    assert stats.pending == 2
    assert stats.dropped_total == 2
    assert stats.dropped_cost_usd == pytest.approx(cost * 2, abs=1e-5)
    status = await gw.budget_status()
    assert status.dropped_audit_rows == 2
    # Dropped rows are gone from the audit log, but their cost still counts: all four calls are in the budget.
    assert status.spent_usd == pytest.approx(cost * 4)

    outage.down = False
    await gw.flush_audit()
    assert {r.id for r in await _db_rows()} == {results[2].call_id, results[3].call_id}  # the newest two
    assert (await gw.budget_status()).spent_usd == pytest.approx(cost * 4)  # 2 dropped + 2 now in the DB


async def test_row_is_dropped_after_the_retry_limit_and_still_counts(
    settings: Settings, outage: _Outage, caplog: pytest.LogCaptureFixture
) -> None:
    outage.down = False
    cost = await _one_call_cost(settings)
    outage.down = True
    gw = _gateway(settings, audit_retry_attempts=2, daily_budget_usd=100.0)
    res = await gw.structured(_req(), Out)
    with caplog.at_level(logging.ERROR, logger="tokiwa.llm.audit_ledger"):
        await gw.flush_audit()  # retry 1 fails
        assert gw.audit_stats().pending == 1
        await gw.flush_audit()  # retry 2 fails: given up
    stats = gw.audit_stats()
    assert (stats.pending, stats.dropped_total) == (0, 1)
    assert any(res.call_id in r.getMessage() and "dropped" in r.getMessage() for r in caplog.records)
    assert (await gw.budget_status()).spent_usd == pytest.approx(cost)
    assert await gw.spent_today_usd() == pytest.approx(cost)


async def test_unreadable_database_falls_back_to_the_process_total(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = _gateway(settings, daily_budget_usd=100.0)
    await gw.structured(_req(), Out)
    await gw.structured(_req(), Out)
    expected = (await gw.budget_status()).spent_usd
    assert expected > 0

    def broken() -> Any:
        raise OperationalError("SELECT ...", {}, Exception("database is locked"))

    monkeypatch.setattr(gw_module, "session_scope", broken)
    status = await gw.budget_status()
    assert status.db_ok is False
    assert status.spent_usd == pytest.approx(expected)
    # check_budget no longer raises a database error into every caller
    gw.settings = settings.model_copy(
        update={"llm": settings.llm.model_copy(update={"daily_budget_usd": expected / 2})}
    )
    with pytest.raises(BudgetExceededError):
        await gw.check_budget()


async def test_mock_provider_has_no_enforced_budget(settings: Settings, mock_llm: Any) -> None:
    status = await gw_module.get_gateway().budget_status()
    assert status.enforced is False
    assert status.ratio is None
    assert status.exceeded is False
    assert status.pending_audit_rows == 0


async def test_retry_after_an_ambiguous_commit_does_not_duplicate(settings: Settings) -> None:
    """The commit raised but the row was stored: the retry finds it by id and counts it as written."""
    gw = _gateway(settings)
    res = await gw.structured(_req(), Out)
    row = (await _db_rows())[0]
    values = {c.name: getattr(row, c.name) for c in LLMCallRow.__table__.columns}
    assert values["id"] == res.call_id
    await audit_ledger._insert(values)  # same id again: no IntegrityError escapes
    assert len(await _db_rows()) == 1


def test_set_gateway_none_resets_the_ledger_but_replacing_keeps_it(settings: Settings) -> None:
    ledger = audit_ledger.get_ledger()
    ledger._dropped_total = 3
    gw_module.set_gateway(
        LLMGateway(provider=RecordingProvider(), settings=settings)
    )  # e.g. a settings change
    assert ledger._dropped_total == 3
    gw_module.set_gateway(None)
    assert ledger._dropped_total == 0


@pytest.fixture(autouse=True)
def _no_leaked_gateway() -> Iterator[None]:
    yield
    gw_module.set_gateway(None)
