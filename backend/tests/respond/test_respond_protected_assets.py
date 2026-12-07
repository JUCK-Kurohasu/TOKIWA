"""Audit #217 (3): assets flagged ``protected_from_block`` are refused like ``response.protected_cidrs``.

Enforced when a proposal is made, when an approved action is executed again under the current settings, and when
the Gate policy is served (an already active block on a newly protected asset stops and is reverted).
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.intel import AssetRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.session import session_scope
from tokiwa.respond import policy
from tokiwa.respond.service import (
    ActionValidationError,
    approve_action,
    create_proposal,
    propose_action,
    revoke_disallowed_actions,
)
from tokiwa.schemas.response import ActionProposal, ActionProposer, ActionStatus
from tokiwa.schemas.triage import ActionType
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")

SERVER = "198.51.100.10"


async def _asset(*, protected: bool, ips: list[str] | None = None, name: str = "web-1") -> str:
    aid = new_id()
    async with session_scope() as s:
        s.add(
            AssetRow(
                id=aid,
                name=name,
                kind="host",
                ips=ips or [SERVER],
                software=[],
                tags=[],
                protected_from_block=protected,
            )
        )
    return aid


def _p(target: str = SERVER, action: ActionType = ActionType.BLOCK_IP) -> ActionProposal:
    return ActionProposal(
        action_type=action, target=target, reason="r", proposed_by=ActionProposer.USER, ttl_minutes=30
    )


async def test_unprotected_assets_can_still_be_blocked(spy) -> None:  # type: ignore[no-untyped-def]
    await _asset(protected=False)
    action = await create_proposal(_p())
    assert action.status is ActionStatus.PROPOSED


@pytest.mark.parametrize(
    "action", [ActionType.BLOCK_IP, ActionType.RATE_LIMIT, ActionType.TARPIT, ActionType.DECEIVE]
)
async def test_protected_asset_is_refused_with_the_reason(spy, action: ActionType) -> None:  # type: ignore[no-untyped-def]
    await _asset(protected=True)
    with pytest.raises(ActionValidationError) as exc:
        await create_proposal(_p(action=action))
    assert "web-1" in str(exc.value) and "protected_from_block" in str(exc.value)
    # Through propose_action (rule / LLM path): dropped and audited, nothing stored.
    assert await propose_action(_p(action=action)) is None


async def test_overlapping_range_is_refused_too(spy) -> None:  # type: ignore[no-untyped-def]
    await _asset(protected=True, ips=["198.51.100.0/28"])
    with pytest.raises(ActionValidationError):
        await create_proposal(_p("198.51.100.0/24"))
    with pytest.raises(ActionValidationError):
        await create_proposal(_p("198.51.100.5"))
    assert (await create_proposal(_p("198.51.100.77"))).status is ActionStatus.PROPOSED


async def test_flag_set_after_the_proposal_blocks_the_execution(spy) -> None:  # type: ignore[no-untyped-def]
    aid = await _asset(protected=False)
    action = await create_proposal(_p())
    async with session_scope() as s:
        row = await s.get(AssetRow, aid)
        assert row is not None
        row.protected_from_block = True
    done = await approve_action(action.id, actor="alice")
    assert done.status is ActionStatus.FAILED and spy.applied == []
    assert "protected_from_block" in str(done.result["error"])


async def test_active_block_stops_being_served_and_is_reverted(spy) -> None:  # type: ignore[no-untyped-def]
    aid = await _asset(protected=False)
    action = await create_proposal(_p())
    done = await approve_action(action.id, actor="alice")
    assert done.status is ActionStatus.ACTIVE
    assert (await policy.build_gate_policy()).blocked == [SERVER]
    async with session_scope() as s:
        row = await s.get(AssetRow, aid)
        assert row is not None
        row.protected_from_block = True
    assert (await policy.build_gate_policy()).blocked == []
    assert await revoke_disallowed_actions(utcnow() + timedelta(seconds=1)) == 1
    async with session_scope() as s:
        stored = await s.get(ResponseActionRow, action.id)
        assert stored is not None and stored.status == ActionStatus.REVERTED.value
        assert "protected_from_block" in stored.result["auto_reverted"]["reason"]


async def test_default_is_off_and_api_round_trip(client, admin_headers) -> None:  # type: ignore[no-untyped-def]
    created = await client.post(
        "/api/v1/assets", json={"name": "db-1", "ips": ["10.1.1.1"]}, headers=admin_headers
    )
    assert created.status_code == 201 and created.json()["protected_from_block"] is False
    aid = created.json()["id"]
    patched = await client.patch(
        f"/api/v1/assets/{aid}", json={"protected_from_block": True}, headers=admin_headers
    )
    assert patched.status_code == 200 and patched.json()["protected_from_block"] is True
    got = await client.get(f"/api/v1/assets/{aid}", headers=admin_headers)
    assert got.json()["protected_from_block"] is True
    # Other edits leave the flag alone; null is refused.
    other = await client.patch(f"/api/v1/assets/{aid}", json={"owner": "ops"}, headers=admin_headers)
    assert other.json()["protected_from_block"] is True
    bad = await client.patch(
        f"/api/v1/assets/{aid}", json={"protected_from_block": None}, headers=admin_headers
    )
    assert bad.status_code == 422
    # The change is audited with old and new value.
    async with session_scope() as s:
        entries = list(
            (
                await s.execute(
                    select(AuditRow).where(AuditRow.action == "asset.update", AuditRow.target == aid)
                )
            ).scalars()
        )
    assert any(e.details.get("protected_from_block") == {"old": False, "new": True} for e in entries)
