"""Issue #199: approval requests no channel accepted are kept, retried with back-off, and listed (offline)."""

from __future__ import annotations

import asyncio
import json
import random
from datetime import timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select, update

from tokiwa.auth.security import create_access_token, hash_password
from tokiwa.config import NotifySettings, reset_settings_cache
from tokiwa.db.models.core import AuditRow, UserRow
from tokiwa.db.models.notify_outbox import NotifyOutboxRow
from tokiwa.db.models.response import NotificationChannelRow
from tokiwa.db.session import session_scope
from tokiwa.notify import outbox, service
from tokiwa.schemas.response import ActionProposer, ActionStatus, ChannelKind, ResponseAction
from tokiwa.schemas.triage import ActionType
from tokiwa.util import new_id, utcnow

pytestmark = pytest.mark.usefixtures("db")

HOOK = "https://hooks.example.com/tokiwa/VERYSECRETTOKEN"
HOOK2 = "https://hooks2.example.com/tokiwa/ROTATEDSECRET"


async def _channel(url: str = HOOK, *, enabled: bool = True, kind: ChannelKind = ChannelKind.WEBHOOK) -> str:
    cid = new_id()
    async with session_scope() as s:
        s.add(
            NotificationChannelRow(
                id=cid,
                kind=kind.value,
                name="ops-hook",
                config={"url": url, "headers": {"X-Auth": "HEADERSECRET"}}
                if kind is ChannelKind.WEBHOOK
                else {"url": url},
                min_severity="medium",
                enabled=enabled,
                created_at=utcnow(),
            )
        )
    return cid


def _action(**kw: Any) -> ResponseAction:
    now = utcnow()
    data: dict[str, Any] = {
        "id": new_id(),
        "created_at": now,
        "updated_at": now,
        "action_type": ActionType.BLOCK_IP,
        "target": "203.0.113.10",
        "params": {},
        "reason": "r",
        "proposed_by": ActionProposer.RULE,
        "incident_id": None,
        "alert_id": None,
        "status": ActionStatus.PROPOSED,
        "reversible": True,
        "ttl_minutes": 60,
        "approved_by": None,
        "approved_at": None,
        "executed_at": None,
        "expires_at": None,
        "reverted_at": None,
        "result": {},
    }
    data.update(kw)
    return ResponseAction(**data)


async def _rows() -> list[NotifyOutboxRow]:
    async with session_scope() as s:
        return list((await s.execute(select(NotifyOutboxRow).order_by(NotifyOutboxRow.created_at))).scalars())


async def _make_due(row_id: str) -> None:
    async with session_scope() as s:
        await s.execute(
            update(NotifyOutboxRow)
            .where(NotifyOutboxRow.id == row_id)
            .values(next_attempt_at=utcnow() - timedelta(seconds=1))
        )


# ---------------------------------------------------------------- queueing


async def test_failed_approval_request_is_queued_without_secrets() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
    (row,) = await _rows()
    assert row.status == "pending" and row.attempts == 1
    assert row.next_attempt_at is not None and row.next_attempt_at > utcnow()
    assert row.expires_at is not None and row.expires_at > utcnow() + timedelta(hours=23)
    assert row.last_error == "HTTP 503"
    assert row.destination == "https://hooks.example.com"
    dump = json.dumps(
        {c.name: str(getattr(row, c.name)) for c in NotifyOutboxRow.__table__.columns}  # type: ignore[attr-defined]
    )
    assert "VERYSECRETTOKEN" not in dump and "HEADERSECRET" not in dump
    assert row.payload["kind"] == "action" and row.payload["data"]["action_id"]


async def test_alert_traffic_is_not_queued(make_alert) -> None:  # type: ignore[no-untyped-def]
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_alert_created(make_alert())
    assert await _rows() == []


async def test_auto_approved_notice_is_not_queued() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action(status=ActionStatus.APPROVED))
    assert await _rows() == []


async def test_not_queued_when_the_outbox_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_NOTIFY__OUTBOX_ENABLED", "false")
    reset_settings_cache()
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
    assert await _rows() == []


async def test_permanent_failure_is_recorded_as_failed_at_once() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(404))
        await service.on_action_proposed(_action())
    (row,) = await _rows()
    assert row.status == "failed" and row.next_attempt_at is None and row.last_error == "HTTP 404"
    async with session_scope() as s:
        audit = (
            (await s.execute(select(AuditRow).where(AuditRow.action == "notify.outbox_failed")))
            .scalars()
            .all()
        )
    assert len(audit) == 1 and "VERYSECRETTOKEN" not in json.dumps(audit[0].details)


async def test_one_channel_failing_queues_only_that_channel() -> None:
    await _channel(HOOK)
    await _channel("https://ok.example.com/h")
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(500))
        mock.post("https://ok.example.com/h").mock(return_value=httpx.Response(200))
        await service.on_action_proposed(_action())
    (row,) = await _rows()
    assert row.destination == "https://hooks.example.com"


# ---------------------------------------------------------------- dedup reservation (#117 semantics)


async def test_reservation_is_kept_while_a_retry_is_queued() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
        await service.on_action_proposed(_action())  # same type + target: the outbox already owns the first
    assert route.call_count == 1
    assert len(await _rows()) == 1


async def test_reservation_is_released_when_nothing_will_be_retried() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(side_effect=[httpx.Response(404), httpx.Response(204)])
        await service.on_action_proposed(_action())
        await service.on_action_proposed(_action())
    assert (
        route.call_count == 2
    )  # as before (#117): a failure that nothing retries does not swallow the next one


# ---------------------------------------------------------------- retry job


async def test_due_row_is_sent_and_marked_sent() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
        (row,) = await _rows()
        # not due yet: nothing happens
        assert (await outbox.process_due())["due"] == 0
        await _make_due(row.id)
        mock.post(HOOK).mock(return_value=httpx.Response(204))
        counts = await outbox.process_due()
    assert counts["sent"] == 1
    (row,) = await _rows()
    assert row.status == "sent" and row.attempts == 2 and row.sent_at is not None and row.last_error is None
    assert row.next_attempt_at is None


async def test_retry_grows_the_delay_and_keeps_pending() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
        (row,) = await _rows()
        first_next = row.next_attempt_at
        await _make_due(row.id)
        counts = await outbox.process_due()
    assert counts["retry"] == 1
    (row,) = await _rows()
    assert row.status == "pending" and row.attempts == 2
    assert row.next_attempt_at is not None and first_next is not None
    # second delay is about twice the first (30 s base, +-20 % jitter): at least 1.3x the first one
    assert (row.next_attempt_at - utcnow()).total_seconds() > 40


async def test_gives_up_at_the_deadline_and_records_failed() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
        (row,) = await _rows()
        async with session_scope() as s:
            await s.execute(
                update(NotifyOutboxRow)
                .where(NotifyOutboxRow.id == row.id)
                .values(
                    next_attempt_at=utcnow() - timedelta(seconds=1),
                    expires_at=utcnow() - timedelta(seconds=1),
                )
            )
        counts = await outbox.process_due()
        assert route.call_count == 2  # the last attempt is still made
    assert counts["failed"] == 1
    (row,) = await _rows()
    assert row.status == "failed" and row.next_attempt_at is None and row.last_error == "HTTP 503"
    async with session_scope() as s:
        audit = (
            (await s.execute(select(AuditRow).where(AuditRow.action == "notify.outbox_failed")))
            .scalars()
            .all()
        )
    assert len(audit) == 1
    assert (await outbox.process_due())["due"] == 0  # final: not picked up again


async def test_retry_uses_the_channels_current_url() -> None:
    cid = await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
        (row,) = await _rows()
        await _make_due(row.id)
        async with session_scope() as s:
            ch = await s.get(NotificationChannelRow, cid)
            assert ch is not None
            ch.config = {"url": HOOK2}
        new = mock.post(HOOK2).mock(return_value=httpx.Response(204))
        await outbox.process_due()
    assert new.call_count == 1


async def test_deleted_channel_cancels_the_row() -> None:
    cid = await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
    (row,) = await _rows()
    await _make_due(row.id)
    async with session_scope() as s:
        ch = await s.get(NotificationChannelRow, cid)
        assert ch is not None
        await s.delete(ch)
    counts = await outbox.process_due()
    assert counts["cancelled"] == 1
    (row,) = await _rows()
    assert row.status == "cancelled"


async def test_disabled_channel_waits_for_the_admin() -> None:
    cid = await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
        (row,) = await _rows()
        async with session_scope() as s:
            ch = await s.get(NotificationChannelRow, cid)
            assert ch is not None
            ch.enabled = False
        await _make_due(row.id)
        await outbox.process_due()
        (row,) = await _rows()
        assert row.status == "pending" and row.attempts == 1
        async with session_scope() as s:
            ch = await s.get(NotificationChannelRow, cid)
            assert ch is not None
            ch.enabled = True
        await _make_due(row.id)
        mock.post(HOOK).mock(return_value=httpx.Response(204))
        counts = await outbox.process_due()
    assert counts["sent"] == 1


async def test_overlapping_runs_send_a_row_once() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
        (row,) = await _rows()
        await _make_due(row.id)
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        before = route.call_count  # the route is shared with the first (failed) attempt
        await asyncio.gather(outbox.process_due(), outbox.process_due())
    assert route.call_count - before == 1


async def test_retention_purges_old_terminal_rows_only() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(404))
        await service.on_action_proposed(_action())
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action(target="203.0.113.99"))
    old = utcnow() - timedelta(days=60)
    async with session_scope() as s:
        await s.execute(update(NotifyOutboxRow).values(updated_at=old))
    await outbox.process_due()
    rows = await _rows()
    assert [r.status for r in rows] == ["pending"]  # the failed one was purged, the live one kept


async def test_429_retry_after_is_a_lower_bound() -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(429, headers={"retry-after": "600"}))
        await service.on_action_proposed(_action())
    (row,) = await _rows()
    assert row.next_attempt_at is not None
    assert (row.next_attempt_at - utcnow()).total_seconds() > 590


# ---------------------------------------------------------------- back-off


def test_backoff_is_exponential_capped_and_jittered() -> None:
    s = NotifySettings(outbox_initial_backoff_seconds=30, outbox_max_backoff_seconds=600)
    rng = random.Random(1)
    for attempt, base in [(1, 30), (2, 60), (3, 120), (4, 240), (5, 480), (6, 600), (12, 600)]:
        for _ in range(20):
            d = outbox.backoff_seconds(attempt, s, rng=rng)
            assert base * 0.8 - 1e-6 <= min(d, 600) <= min(base * 1.2, 600) + 1e-6
    assert len({outbox.backoff_seconds(3, s, rng=rng) for _ in range(20)}) > 1  # jitter
    assert outbox.backoff_seconds(1, s, retry_after=900) == 900
    tiny = NotifySettings(outbox_initial_backoff_seconds=0.001)
    assert outbox.backoff_seconds(1, tiny) >= 5.0  # never a hot loop


def test_default_give_up_is_24_hours() -> None:
    assert NotifySettings().outbox_give_up_hours == 24


# ---------------------------------------------------------------- API


async def _analyst_headers() -> dict[str, str]:
    row = UserRow(
        id=new_id(),
        username=f"analyst-{new_id()[:8]}",
        password_hash=hash_password("correct-horse-battery"),
        role="analyst",
        created_at=utcnow(),
    )
    async with session_scope() as s:
        s.add(row)
    token, _ = create_access_token(row.id, row.username, row.role)
    return {"Authorization": f"Bearer {token}"}


async def test_outbox_api_lists_unreached_for_admins_only(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    await _channel()
    with respx.mock(assert_all_called=False) as mock:
        mock.post(HOOK).mock(return_value=httpx.Response(503))
        await service.on_action_proposed(_action())
        mock.post(HOOK).mock(return_value=httpx.Response(404))
        await service.on_action_proposed(_action(target="203.0.113.77"))
        mock.post(HOOK).mock(return_value=httpx.Response(204))
        await service.on_action_proposed(_action(target="203.0.113.88"))  # delivered: not listed

    analyst = await _analyst_headers()
    assert (await client.get("/api/v1/notify/outbox", headers=analyst)).status_code == 403
    assert (await client.get("/api/v1/notify/outbox")).status_code == 401

    r = await client.get("/api/v1/notify/outbox", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 2
    assert {i["status"] for i in body["items"]} == {"pending", "failed"}
    item = next(i for i in body["items"] if i["status"] == "pending")
    assert set(item) >= {
        "id", "status", "channel_id", "channel_kind", "channel_name", "destination", "title", "action_id",
        "attempts", "next_attempt_at", "last_attempt_at", "expires_at", "last_error",
    }  # fmt: skip
    assert item["destination"] == "https://hooks.example.com" and item["attempts"] == 1
    assert "VERYSECRETTOKEN" not in r.text and "HEADERSECRET" not in r.text

    only_failed = await client.get("/api/v1/notify/outbox?status=failed", headers=admin_headers)
    assert [i["status"] for i in only_failed.json()["items"]] == ["failed"]
    assert (await client.get("/api/v1/notify/outbox?status=bogus", headers=admin_headers)).status_code == 422
