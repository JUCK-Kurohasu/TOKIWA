"""Helpers for the self-monitoring tests (tokens with a chosen ``last_used``, alerts by rule)."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from sqlalchemy import select, update

from tokiwa.auth.api_tokens import issue_token
from tokiwa.db.models.core import ApiTokenRow
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.selfmon import counters
from tokiwa.selfmon.checks import audit_seen
from tokiwa.util import utcnow


@pytest.fixture(autouse=True)
def _fresh_counters() -> None:
    counters.reset()
    audit_seen.reset()


async def make_token(
    name: str,
    scopes: list[str] | None = None,
    *,
    minutes_ago: float | None = None,
    rotated_from: str | None = None,
    revoked: bool = False,
    last_used: datetime | None = None,
) -> tuple[str, str]:
    """Create a token; returns (id, plaintext). ``minutes_ago`` sets ``last_used`` (None = never used)."""
    async with session_scope() as session:
        issued = await issue_token(
            session, name=name, scopes=scopes or ["ingest"], actor="test", rotated_from=rotated_from
        )
        row_id, plain = issued.row.id, issued.plaintext
    stamp = last_used or (None if minutes_ago is None else utcnow() - timedelta(minutes=minutes_ago))
    await set_token(row_id, last_used=stamp, revoked=revoked)
    return row_id, plain


async def set_token(token_id: str, **values: object) -> None:
    async with session_scope() as session:
        await session.execute(update(ApiTokenRow).where(ApiTokenRow.id == token_id).values(**values))


async def alerts(rule_id: str) -> list[AlertRow]:
    async with session_scope() as session:
        rows = await session.execute(
            select(AlertRow).where(AlertRow.rule_id == rule_id).order_by(AlertRow.created_at)
        )
        return list(rows.scalars())
