"""Audit #117: notifications during an attack peak — concurrent duplicates, per-channel budget, digests."""

from __future__ import annotations

import asyncio

import httpx
import pytest
import respx

from tokiwa.config import reset_settings_cache
from tokiwa.db.models.response import NotificationChannelRow
from tokiwa.db.session import session_scope
from tokiwa.notify import service
from tokiwa.schemas.common import Severity
from tokiwa.schemas.response import ChannelKind
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")

HOOK = "https://hooks.example.com/tokiwa/SECRET"


async def _channel() -> str:
    cid = new_id()
    async with session_scope() as s:
        s.add(
            NotificationChannelRow(
                id=cid,
                kind=ChannelKind.WEBHOOK.value,
                name="ops",
                config={"url": HOOK},
                min_severity="medium",
                enabled=True,
                created_at=utcnow(),
            )
        )
    return cid


async def test_concurrent_duplicates_send_once(make_alert) -> None:  # type: ignore[no-untyped-def]
    """20 alerts for the same source arriving together: one notification (the check used to race the mark)."""
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        alerts = [make_alert(severity=Severity.HIGH, source_ip="198.51.100.9") for _ in range(20)]
        await asyncio.gather(*(service.on_alert_created(a) for a in alerts))
    assert route.call_count == 1


async def test_failed_delivery_releases_the_reservation(make_alert) -> None:  # type: ignore[no-untyped-def]
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(side_effect=[httpx.Response(500), httpx.Response(204)])
        await service.on_alert_created(make_alert(severity=Severity.HIGH, source_ip="198.51.100.9"))
        await service.on_alert_created(make_alert(severity=Severity.HIGH, source_ip="198.51.100.9"))
    assert route.call_count == 2  # the outage did not swallow the next one


async def test_rotating_addresses_of_one_campaign_share_the_window(make_alert) -> None:  # type: ignore[no-untyped-def]
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(10):
            a = make_alert(severity=Severity.HIGH, source_ip=f"198.51.100.{i}", entities={"campaign": "c123"})
            await service.on_alert_created(a)
    assert route.call_count == 1


async def test_budget_holds_back_and_digest_sums_up(make_alert, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("TOKIWA_NOTIFY__MAX_PER_MINUTE", "3")
    reset_settings_cache()
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        for i in range(10):  # distinct sources: dedup does not apply
            await service.on_alert_created(make_alert(severity=Severity.HIGH, source_ip=f"203.0.113.{i}"))
        assert route.call_count == 3
        # An approval request is never held back by the budget.
        from test_notify_service import _action

        action = _action(target="203.0.113.50")
        await service.dispatch(service.render_action(action, pending=True))
        assert route.call_count == 4
        await service.flush_digests()
        assert route.call_count == 5
        digest = route.calls[-1].request.content.decode()
        assert "7" in digest  # the 7 held-back alerts, summed up
        await service.flush_digests()
        assert route.call_count == 5  # nothing left to sum up
