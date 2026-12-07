"""``system.llm_budget`` (thresholds with hysteresis), ``system.triage_backlog``, audit-row health (audit #79)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from tokiwa.config import SelfMonitorSettings, Settings
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.llm.audit_ledger import BudgetStatus
from tokiwa.schemas.alerts import AlertStatus
from tokiwa.selfmon import jobs
from tokiwa.selfmon.checks import (
    AuditSeen,
    Backlog,
    audit_gap_reasons,
    backlog_cleared,
    backlog_exceeded,
    plan_budget,
    triage_backlog_status,
)
from tokiwa.util import new_id, utcnow

from .conftest import alerts

THRESHOLDS = [0.5, 0.8, 1.0]


def _status(
    ratio: float | None, *, enforced: bool = True, budget: float = 10.0, **kw: object
) -> BudgetStatus:
    spent = 0.0 if ratio is None else ratio * budget
    return BudgetStatus(
        budget_usd=budget,
        spent_usd=spent,
        db_spent_usd=spent,
        unwritten_usd=0.0,
        ratio=ratio if enforced else None,
        enforced=enforced,
        exceeded=enforced and ratio is not None and ratio >= 1.0,
        **kw,  # type: ignore[arg-type]
    )


# ---------------------------------------------------------------------------------------------- budget: the plan
def test_plan_fires_each_threshold_once_and_rearms_below_the_margin() -> None:
    fire, rearm = plan_budget(0.55, THRESHOLDS, set(), 0.05)
    assert (fire, rearm) == ([0.5], [])
    assert plan_budget(0.6, THRESHOLDS, {0.5}, 0.05) == ([], [])  # already reported
    assert plan_budget(0.47, THRESHOLDS, {0.5}, 0.05) == ([], [])  # inside the margin: still reported
    assert plan_budget(0.44, THRESHOLDS, {0.5}, 0.05) == ([], [0.5])  # below threshold - margin: re-armed
    assert plan_budget(1.2, THRESHOLDS, set(), 0.05) == ([0.5, 0.8, 1.0], [])  # one jump crosses all of them
    assert plan_budget(0.9, [0.8], {0.5}, 0.05) == (
        [0.8],
        [0.5],
    )  # a threshold removed from the list is cleaned up


async def test_a_ratio_that_flickers_around_a_threshold_raises_once(
    db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    current: list[BudgetStatus] = []

    async def fake() -> BudgetStatus:
        return current[0]

    monkeypatch.setattr("tokiwa.llm.gateway.budget_status", fake)
    raised: list[tuple[float, int]] = []
    # 0.55 crosses 50 %; the flicker between 0.47 and 0.6 stays inside the margin; 0.85 crosses 80 %;
    # 0.78 / 0.76 stay armed-off, 0.74 re-arms, 0.82 crosses again; 1.05 crosses 100 %; 0.98 / 0.94... see below
    for ratio in (
        0.3,
        0.55,
        0.6,
        0.52,
        0.47,
        0.55,
        0.85,
        0.78,
        0.76,
        0.74,
        0.82,
        1.05,
        0.98,
        0.96,
        1.01,
        0.94,
        1.02,
    ):
        current[:] = [_status(ratio)]
        out = await jobs.run_checks(utcnow())
        raised.append((ratio, out["budget"]))
    assert [r for r, n in raised if n] == [0.55, 0.85, 0.82, 1.05, 1.02]
    # 0.98 / 0.96 / 1.01 did not re-arm 100 % (not below 0.95); 0.94 did, so 1.02 reported it again

    rows = await alerts("system.llm_budget")
    assert {r.severity for r in rows} == {"info", "medium", "high"}
    assert all(r.source_ip is None and r.evidence_event_ids == [] for r in rows)


async def test_one_jump_over_all_thresholds_is_one_alert_for_the_highest(
    db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake() -> BudgetStatus:
        return _status(1.3)

    monkeypatch.setattr("tokiwa.llm.gateway.budget_status", fake)
    assert (await jobs.run_checks(utcnow()))["budget"] == 1
    (alert,) = await alerts("system.llm_budget")
    assert alert.severity == "high" and alert.details["threshold"] == 1.0
    assert (await jobs.run_checks(utcnow()))["budget"] == 0  # the lower thresholds were claimed with it


async def test_nothing_without_an_enforced_budget(db: None, monkeypatch: pytest.MonkeyPatch) -> None:
    for status in (_status(None, enforced=False), _status(0.9, enforced=False, budget=0.0)):

        async def fake(s: BudgetStatus = status) -> BudgetStatus:
            return s

        monkeypatch.setattr("tokiwa.llm.gateway.budget_status", fake)
        out = await jobs.run_checks(utcnow())
        assert out["budget"] == 0 and out["audit"] == 0
    assert await alerts("system.llm_budget") == []


async def test_the_real_gateway_with_the_mock_provider_reports_nothing(db: None, settings: Settings) -> None:
    out = await jobs.run_checks(utcnow())  # budget_status() of the default (mock) gateway
    assert out["budget"] == 0 and out["audit"] == 0


# ---------------------------------------------------------------------------------------------- audit rows
def test_audit_gap_is_reported_when_it_gets_worse_not_while_it_lasts() -> None:
    seen = AuditSeen()
    assert audit_gap_reasons(_status(0.2), seen) == []
    assert len(audit_gap_reasons(_status(0.2, db_ok=False), seen)) == 1
    assert audit_gap_reasons(_status(0.2, db_ok=False), seen) == []  # lasting: not again
    assert audit_gap_reasons(_status(0.2, db_ok=True), seen) == []
    assert len(audit_gap_reasons(_status(0.2, db_ok=False), seen)) == 1  # a new episode
    assert len(audit_gap_reasons(_status(0.2, dropped_audit_rows=3), seen)) == 1
    assert audit_gap_reasons(_status(0.2, dropped_audit_rows=3), seen) == []
    assert len(audit_gap_reasons(_status(0.2, dropped_audit_rows=4), seen)) == 1


async def test_audit_gap_job_raises_a_medium_alert(db: None, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake() -> BudgetStatus:
        return _status(0.2, dropped_audit_rows=2, dropped_cost_usd=0.4, pending_audit_rows=5)

    monkeypatch.setattr("tokiwa.llm.gateway.budget_status", fake)
    assert (await jobs.run_checks(utcnow()))["audit"] == 1
    assert (await jobs.run_checks(utcnow()))["audit"] == 0
    (alert,) = await alerts("system.llm_audit_gap")
    assert alert.severity == "medium" and alert.details["dropped_audit_rows"] == 2


# ---------------------------------------------------------------------------------------------- triage backlog
def test_backlog_thresholds_and_rearm() -> None:
    cfg = SelfMonitorSettings(backlog_alert_count=100, backlog_alert_age_minutes=30, backlog_rearm_ratio=0.5)
    assert not backlog_exceeded(Backlog(99, 600.0), cfg)
    assert backlog_exceeded(Backlog(100, None), cfg)
    assert backlog_exceeded(Backlog(3, 31 * 60.0), cfg)
    assert not backlog_cleared(Backlog(60, 0.0), cfg)  # still above half the count threshold
    assert not backlog_cleared(Backlog(5, 20 * 60.0), cfg)  # still above half the age threshold
    assert backlog_cleared(Backlog(50, 14 * 60.0), cfg)
    off = SelfMonitorSettings(backlog_alert_count=0, backlog_alert_age_minutes=0)
    assert not backlog_exceeded(Backlog(10_000, 10_000.0), off)


async def test_backlog_job_raises_once_and_rearms_after_it_drained(
    db: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = [Backlog(0, None)]

    async def fake(now: object) -> Backlog:
        return state[0]

    monkeypatch.setattr("tokiwa.selfmon.jobs.triage_backlog_status", fake)
    seq = [
        Backlog(10, 60.0),
        Backlog(150, 600.0),
        Backlog(400, 4000.0),
        Backlog(80, 900.0),
        Backlog(20, 100.0),
    ]
    raised = []
    for b in seq:
        state[0] = b
        raised.append((await jobs.run_checks(utcnow()))["backlog"])
    assert raised == [0, 1, 0, 0, 0]
    state[0] = Backlog(30, 1900.0)  # drained to 20 earlier -> re-armed, and the age is over the limit again
    assert (await jobs.run_checks(utcnow()))["backlog"] == 1
    rows = await alerts("system.triage_backlog")
    assert rows and rows[0].source_ip is None and rows[0].severity == "medium"


async def test_backlog_is_off_without_auto_triage(
    db: None, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings.triage, "auto_triage", False)

    async def boom(now: object) -> Backlog:
        raise AssertionError("must not be read when auto triage is off")

    monkeypatch.setattr("tokiwa.selfmon.jobs.triage_backlog_status", boom)
    assert (await jobs.run_checks(utcnow()))["backlog"] == 0


async def test_backlog_query_ignores_leftovers_older_than_the_sweep_horizon(db: None) -> None:
    now = utcnow()

    async def add(age: timedelta, *, triaged: bool = False, status: str = "new") -> None:
        async with session_scope() as s:
            s.add(
                AlertRow(
                    id=new_id(),
                    created_at=now - age,
                    updated_at=now - age,
                    first_seen=now - age,
                    last_seen=now - age,
                    count=1,
                    fingerprint=new_id(),
                    rule_id="x.y",
                    detector="x.y",
                    title="t",
                    description="",
                    severity="medium",
                    confidence=0.5,
                    category="anomaly",
                    entities={},
                    evidence_event_ids=[],
                    tags=[],
                    details={},
                    status=status,
                    **(
                        {"triage": {"x": 1}} if triaged else {}
                    ),  # omitted = SQL NULL (None would store JSON null)
                )
            )

    await add(timedelta(minutes=45))
    await add(timedelta(minutes=5))
    await add(timedelta(days=3))  # never swept: not counted
    await add(timedelta(minutes=50), triaged=True)
    await add(timedelta(minutes=50), status=AlertStatus.RESOLVED.value)
    b = await triage_backlog_status(now)
    assert b.count == 2 and b.oldest_age_seconds is not None and 44 * 60 < b.oldest_age_seconds < 46 * 60
