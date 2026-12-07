"""One alert per episode, across workers and restarts: claims kept in ``settings_kv``.

Why not just the alert fingerprint: the detection engine merges alerts with the same fingerprint only inside
``detection.dedup_window_seconds`` (5 min) and ``dedup_max_merge_seconds`` (24 h), two workers can both read "no open
alert" and both insert, and an analyst who resolves the alert makes the next run create it again. A claim is a row
whose primary key is the episode; inserting it is atomic in SQLite and PostgreSQL, so exactly one writer wins.

The claim and the alert are written in the *same* transaction: a failed alert write also withdraws the claim (the
episode is tried again on the next run), and a lost race raises ``IntegrityError`` before anything else is written.
No migration: the table is the existing key/value store, keys are ``selfmon.claim.<kind>.<id>``.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from tokiwa.db.models.core import SettingRow
from tokiwa.db.session import session_scope
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

PREFIX = "selfmon.claim."


class _AlreadyClaimed(Exception):
    pass


def key(kind: str, ident: str = "") -> str:
    return f"{PREFIX}{kind}.{ident}"[:128] if ident else f"{PREFIX}{kind}"[:128]


async def claim_and_raise(claims: dict[str, dict[str, Any]], drafts: list[AlertDraft]) -> bool:
    """Claim every key in ``claims`` and persist ``drafts`` in one transaction; False when somebody had a claim.

    Returns True when the alerts were written (and published: notification, triage, ...).
    """
    from tokiwa.detect.engine import get_detection_engine

    engine = get_detection_engine()
    try:
        async with session_scope() as session:
            now = utcnow()
            for k, value in claims.items():
                session.add(SettingRow(key=k, value=value, updated_at=now))
            try:
                await session.flush()
            except IntegrityError:
                raise _AlreadyClaimed from None
            created, updated, escalated = await engine.persist(session, drafts)
    except _AlreadyClaimed:
        return False
    await engine.publish(created, updated, escalated)
    return True


async def claimed_keys(prefix: str) -> set[str]:
    async with session_scope() as session:
        rows = await session.execute(select(SettingRow.key).where(SettingRow.key.like(f"{prefix}%")))
        return set(rows.scalars())


async def release(keys: list[str]) -> None:
    """Withdraw claims (the condition cleared: the next episode may be raised again). Idempotent."""
    if not keys:
        return
    async with session_scope() as session:
        await session.execute(delete(SettingRow).where(SettingRow.key.in_(keys)))


async def purge_older_than(prefix: str, days: float) -> int:
    cutoff = utcnow() - timedelta(days=days)
    async with session_scope() as session:
        res = await session.execute(
            delete(SettingRow).where(SettingRow.key.like(f"{prefix}%"), SettingRow.updated_at < cutoff)
        )
        return int(res.rowcount or 0)  # type: ignore[attr-defined]
