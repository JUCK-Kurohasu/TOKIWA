"""Issue #188 (ii): approval requests of one campaign / incident are sent as one message after the first (offline)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select

from tokiwa.config import reset_settings_cache
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.notify_outbox import NotifyOutboxRow
from tokiwa.db.models.response import NotificationChannelRow, ResponseActionRow
from tokiwa.db.session import session_scope
from tokiwa.notify import service
from tokiwa.schemas.response import ActionProposer, ActionStatus, ChannelKind, ResponseAction
from tokiwa.schemas.triage import ActionType
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")

HOOK = "https://hooks.example.com/tokiwa/SECRET"


async def _channel() -> None:
    async with session_scope() as s:
        s.add(
            NotificationChannelRow(
                id=new_id(),
                kind=ChannelKind.WEBHOOK.value,
                name="ops",
                config={"url": HOOK},
                min_severity="medium",
                enabled=True,
                created_at=utcnow(),
            )
        )


async def _alert(make_alert, **kw: Any) -> str:  # type: ignore[no-untyped-def]
    alert = make_alert(**kw)
    data = alert.model_dump()
    data.pop("triage", None)
    async with session_scope() as s:
        s.add(AlertRow(**data))
    return alert.id


async def _proposal(
    ip: str,
    *,
    alert_id: str | None = None,
    incident_id: str | None = None,
    status: ActionStatus = ActionStatus.PROPOSED,
    reason: str = "recon",
) -> ResponseAction:
    """A proposal stored in the database, as ``respond`` would have written it."""
    now = utcnow()
    action = ResponseAction(
        id=new_id(),
        created_at=now,
        updated_at=now,
        action_type=ActionType.BLOCK_IP,
        target=ip,
        params={},
        reason=reason,
        proposed_by=ActionProposer.RULE,
        incident_id=incident_id,
        alert_id=alert_id,
        status=status,
        reversible=True,
        ttl_minutes=60,
        approved_by=None,
        approved_at=None,
        executed_at=None,
        expires_at=None,
        reverted_at=None,
        result={},
    )
    async with session_scope() as s:
        s.add(
            ResponseActionRow(
                id=action.id,
                action_type=action.action_type.value,
                target=ip,
                params={},
                reason=reason,
                proposed_by="rule",
                incident_id=incident_id,
                alert_id=alert_id,
                status=status.value,
                reversible=True,
                ttl_minutes=60,
                result={},
            )
        )
    return action


def _expire_windows() -> None:
    for g in service._groups.values():
        g.window_end = 0.0


def _bodies(route: respx.Route) -> list[dict[str, Any]]:
    return [json.loads(c.request.content) for c in route.calls]


async def test_first_goes_at_once_the_rest_become_one_message(make_alert) -> None:  # type: ignore[no-untyped-def]
    await _channel()
    alert_id = await _alert(make_alert, entities={"campaign": "camp1"})
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        actions = [await _proposal(f"198.51.100.{i}", alert_id=alert_id) for i in range(1, 6)]
        for a in actions:
            await service.on_action_proposed(a)
        assert route.call_count == 1  # only the first, at once
        assert actions[0].target in json.dumps(_bodies(route)[0])

        await service.flush_proposal_groups()  # window still open: nothing yet
        assert route.call_count == 1

        _expire_windows()
        await service.flush_proposal_groups()
        assert route.call_count == 2
        grouped = _bodies(route)[1]
    assert grouped["kind"] == "action" and grouped["data"]["count"] == 4
    assert grouped["data"]["group"] == {"scope": "campaign", "id": "camp1"}
    assert grouped["data"]["action_ids"] == [a.id for a in actions[1:]]
    assert "198.51.100.2" in grouped["text"] and "198.51.100.5" in grouped["text"]
    assert "recon" not in json.dumps(grouped)  # no free text from the proposal
    # the proposals themselves are untouched and still waiting for a human
    async with session_scope() as s:
        rows = (await s.execute(select(ResponseActionRow))).scalars().all()
    assert len(rows) == 5 and {r.status for r in rows} == {"proposed"}


async def test_another_campaign_is_independent(make_alert) -> None:  # type: ignore[no-untyped-def]
    await _channel()
    a1 = await _alert(make_alert, entities={"campaign": "c1"})
    a2 = await _alert(make_alert, entities={"campaign": "c2"})
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        await service.on_action_proposed(await _proposal("198.51.100.1", alert_id=a1))
        await service.on_action_proposed(await _proposal("198.51.100.2", alert_id=a2))
        assert route.call_count == 2  # each campaign's first request goes out at once


async def test_incident_is_used_when_there_is_no_campaign(make_alert) -> None:  # type: ignore[no-untyped-def]
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", incident_id="inc-1"))
        assert route.call_count == 1
        _expire_windows()
        await service.flush_proposal_groups()
        grouped = _bodies(route)[1]
    assert grouped["data"]["group"] == {"scope": "incident", "id": "inc-1"} and grouped["data"]["count"] == 2


async def test_alert_without_campaign_falls_back_to_its_incident(make_alert) -> None:  # type: ignore[no-untyped-def]
    await _channel()
    alert_id = await _alert(make_alert, incident_id="inc-9")
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 3):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", alert_id=alert_id))
        assert route.call_count == 1


async def test_proposals_without_campaign_or_incident_are_never_held() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}"))
    assert route.call_count == 3


async def test_grouping_can_be_turned_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_NOTIFY__PROPOSAL_GROUP_SECONDS", "0")
    reset_settings_cache()
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", incident_id="inc-1"))
    assert route.call_count == 3


async def test_decided_proposals_are_left_out_and_a_single_one_is_sent_normally() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        first = await _proposal("198.51.100.1", incident_id="inc-1")
        second = await _proposal("198.51.100.2", incident_id="inc-1")
        third = await _proposal("198.51.100.3", incident_id="inc-1")
        for a in (first, second, third):
            await service.on_action_proposed(a)
        async with session_scope() as s:
            row = await s.get(ResponseActionRow, second.id)
            assert row is not None
            row.status = "rejected"  # decided while the window was open
        _expire_windows()
        await service.flush_proposal_groups()
        assert route.call_count == 2
        last = _bodies(route)[1]
    assert last["data"].get("action_id") == third.id  # one left: the ordinary single approval request
    assert "group" not in last["data"]


async def test_nothing_is_sent_when_everything_was_decided() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        await service.on_action_proposed(await _proposal("198.51.100.1", incident_id="inc-1"))
        second = await _proposal("198.51.100.2", incident_id="inc-1")
        await service.on_action_proposed(second)
        async with session_scope() as s:
            row = await s.get(ResponseActionRow, second.id)
            assert row is not None
            row.status = "approved"
        _expire_windows()
        await service.flush_proposal_groups()
    assert route.call_count == 1


async def test_a_new_window_starts_after_a_flush() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", incident_id="inc-1"))
        _expire_windows()
        await service.flush_proposal_groups()
        assert route.call_count == 2
        # later requests are collected again (one message per window), not sent one by one
        for i in range(4, 7):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", incident_id="inc-1"))
        assert route.call_count == 2
        _expire_windows()
        await service.flush_proposal_groups()
        assert route.call_count == 3
        # an empty window just ends
        _expire_windows()
        await service.flush_proposal_groups()
    assert service._groups == {}


async def test_overdue_group_is_sent_by_the_next_arrival() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", incident_id="inc-1"))
        _expire_windows()  # the periodic job has not run yet
        await service.on_action_proposed(await _proposal("198.51.100.9", incident_id="inc-1"))
        assert route.call_count == 3  # first, the new arrival at once, and the two overdue ones together
        assert _bodies(route)[2]["data"]["count"] == 2


async def test_auto_approved_notices_are_not_grouped() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(
                await _proposal(f"198.51.100.{i}", incident_id="inc-1", status=ActionStatus.APPROVED)
            )
    assert route.call_count == 3


async def test_grouped_message_goes_through_the_outbox() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", incident_id="inc-1"))
        route.mock(return_value=httpx.Response(503))
        _expire_windows()
        await service.flush_proposal_groups()
    async with session_scope() as s:
        (row,) = (await s.execute(select(NotifyOutboxRow))).scalars().all()
    assert row.status == "pending" and row.payload["data"]["count"] == 2 and row.action_id
    assert "SECRET" not in json.dumps(row.payload)


async def test_ip_addresses_stay_hidden_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_NOTIFY__INCLUDE_SOURCE_IP", "false")
    reset_settings_cache()
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", incident_id="inc-1"))
        _expire_windows()
        await service.flush_proposal_groups()
        text = json.dumps(_bodies(route)[1])
    assert "198.51.100" not in text and "(hidden)" in text


async def test_pending_group_is_flushed_at_shutdown() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(1, 4):
            await service.on_action_proposed(await _proposal(f"198.51.100.{i}", incident_id="inc-1"))
        await service._flush_groups_on_shutdown()
    assert route.call_count == 2
