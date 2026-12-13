"""Per-rule false-positive rate (#209, ADR-0012 S1): GET /api/v1/stats/false-positive-rates.

Read-only aggregate over ``alerts`` (any logged-in user, like the alert list). Its own prefix: ``/alerts/<word>`` would
be captured by ``GET /alerts/{alert_id}``. The rate counts only what analysts *marked* ``false_positive``: an alert
closed as resolved without the mark, or never reviewed, is not a false positive here, so the number is a lower bound
of the real one (the response says so in ``note``).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import case, func, select

from tokiwa.api.deps import CurrentUser, DbSession
from tokiwa.db.models.detection import AlertRow
from tokiwa.schemas.alerts import AlertStatus
from tokiwa.schemas.rule_stats import RuleFalsePositiveRate, RuleFalsePositiveRates
from tokiwa.util import utcnow

router = APIRouter(prefix="/api/v1/stats", tags=["alerts"])

MAX_DAYS = 365
MAX_RULES = 500


@router.get("/false-positive-rates", response_model=RuleFalsePositiveRates)
async def false_positive_rates(
    session: DbSession,
    _: CurrentUser,
    days: Annotated[int, Query(ge=1, le=MAX_DAYS)] = 30,
    min_total: Annotated[int, Query(ge=1, le=100_000)] = 1,
    limit: Annotated[int, Query(ge=1, le=MAX_RULES)] = 200,
) -> RuleFalsePositiveRates:
    """Per ``rule_id``: alerts first seen in the last ``days`` days, how many were marked false_positive.

    Sorted by rate, then by the number of false positives, then by total (most suspect rules first). Rules with fewer
    than ``min_total`` alerts are left out (a rate of 1/1 says little).
    """
    now = utcnow()
    since = now - timedelta(days=days)
    fp = func.sum(case((AlertRow.status == AlertStatus.FALSE_POSITIVE.value, 1), else_=0))
    resolved = func.sum(case((AlertRow.status == AlertStatus.RESOLVED.value, 1), else_=0))
    total = func.count()
    rows = (
        await session.execute(
            select(AlertRow.rule_id, total, fp, resolved)
            .where(AlertRow.first_seen >= since)
            .group_by(AlertRow.rule_id)
        )
    ).all()
    items: list[RuleFalsePositiveRate] = []
    for rule_id, n, n_fp, n_res in rows:
        n, n_fp, n_res = int(n), int(n_fp or 0), int(n_res or 0)
        if n < min_total:
            continue
        closed = n_fp + n_res
        items.append(
            RuleFalsePositiveRate(
                rule_id=rule_id,
                total=n,
                false_positive=n_fp,
                resolved=n_res,
                rate=round(n_fp / n, 4),
                closed_rate=round(n_fp / closed, 4) if closed else None,
            )
        )
    items.sort(key=lambda r: (-r.rate, -r.false_positive, -r.total, r.rule_id))
    return RuleFalsePositiveRates(
        since=since,
        days=days,
        total_alerts=sum(r.total for r in items),
        total_false_positive=sum(r.false_positive for r in items),
        items=items[:limit],
    )
