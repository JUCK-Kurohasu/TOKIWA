"""``system.deception_config``: an opt-in Gate derivation key that cannot be used is raised once per episode.

Decision 2026-12-09 (要判断 1 -> D): the server keeps running (no decoys) outside TOKIWA_STRICT_CONFIG=1, so the
operator has to hear about it without opening the health page.
"""

from __future__ import annotations

import pytest
from pydantic import SecretStr
from sqlalchemy import select

from tokiwa.config import Settings
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.deception import service
from tokiwa.selfmon import jobs
from tokiwa.selfmon.checks import RULE_DECEPTION_CONFIG, deception_key_error
from tokiwa.util import utcnow

GOOD = "ab" * 32
BAD = "zz-not-a-hex-key"


def _key(settings: Settings, value: str | None, old: str | None = None) -> None:
    settings.deception.gate_derive_key = SecretStr(value) if value else None
    settings.deception.gate_derive_old_keys = SecretStr(old) if old else None
    service.invalidate()


async def _alerts() -> list[AlertRow]:
    async with session_scope() as session:
        rows = await session.execute(select(AlertRow).where(AlertRow.rule_id == RULE_DECEPTION_CONFIG))
        return list(rows.scalars())


def test_the_decision_is_settings_only(settings: Settings) -> None:
    assert (
        deception_key_error(settings.deception) is None
    )  # unset: values in the policy (a warning, not this)
    _key(settings, GOOD)
    assert deception_key_error(settings.deception) is None
    _key(settings, BAD)
    err = deception_key_error(settings.deception)
    assert err is not None and "gate_derive_key" in err and BAD not in err
    _key(settings, GOOD, old=BAD)
    err = deception_key_error(settings.deception)
    assert err is not None and "gate_derive_old_keys" in err
    settings.deception.enabled = False
    assert deception_key_error(settings.deception) is None


@pytest.mark.usefixtures("db")
async def test_raised_once_rearmed_when_fixed(settings: Settings) -> None:
    _key(settings, BAD)
    assert (await jobs.run_checks(utcnow()))["deception_config"] == 1
    assert (await jobs.run_checks(utcnow()))["deception_config"] == 0  # same episode: no second alert
    [row] = await _alerts()
    assert row.severity == "medium" and row.source_ip is None
    assert BAD not in (row.description or "") and BAD not in str(row.details)
    assert "TOKIWA_STRICT_CONFIG" in (row.description or "")

    _key(settings, GOOD)  # fixed: the claim is released
    assert (await jobs.run_checks(utcnow()))["deception_config"] == 0
    assert jobs.DECEPTION_CLAIM not in await jobs.claims.claimed_keys(jobs.DECEPTION_CLAIM)

    _key(settings, BAD)  # broken again: a new episode
    assert (await jobs.run_checks(utcnow()))["deception_config"] == 1


@pytest.mark.usefixtures("db")
async def test_nothing_while_unset_or_deception_is_off(settings: Settings) -> None:
    assert (await jobs.run_checks(utcnow()))["deception_config"] == 0
    _key(settings, BAD)
    settings.deception.enabled = False
    assert (await jobs.run_checks(utcnow()))["deception_config"] == 0
    assert await _alerts() == []
