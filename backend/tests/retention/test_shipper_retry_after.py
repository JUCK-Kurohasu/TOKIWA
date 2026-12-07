"""Gate shipper: ``Retry-After`` of a 429 / 503 lengthens the wait (audit #171, #231)."""

from __future__ import annotations

import asyncio

import httpx

from tokiwa.gate.shipper import MAX_RETRY_AFTER_S, EventShipper, parse_retry_after
from tokiwa.schemas.events import Event, EventKind


def _shipper(status: int, headers: dict[str, str]) -> tuple[EventShipper, httpx.AsyncClient]:
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(status, headers=headers, json={})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    shipper = EventShipper(
        client, "http://tokiwa.test", "tkw_x", batch_size=3, flush_interval=0.05, max_queue=10
    )
    shipper.submit(Event(kind=EventKind.HTTP, dataset="gate.http"))
    return shipper, client


async def _wait_after(status: int, headers: dict[str, str]) -> tuple[float, int]:
    shipper, client = _shipper(status, headers)
    async with client:
        await shipper.flush()
        return shipper._retry_at - asyncio.get_running_loop().time(), len(shipper)


async def test_retry_after_on_429_and_503_is_honoured_and_the_events_are_kept() -> None:
    for status in (429, 503):
        wait, queued = await _wait_after(status, {"Retry-After": "120"})
        assert 100 < wait <= 120 and queued == 1


async def test_retry_after_is_capped() -> None:
    wait, _ = await _wait_after(503, {"Retry-After": "86400"})
    assert MAX_RETRY_AFTER_S - 5 < wait <= MAX_RETRY_AFTER_S


async def test_without_the_header_or_with_garbage_the_normal_backoff_applies() -> None:
    for headers in (
        {},
        {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"},
        {"Retry-After": "-5"},
        {"Retry-After": "abc"},
    ):
        wait, queued = await _wait_after(503, headers)
        assert wait < 1.0 and queued == 1  # flush_interval 0.05 * 2**0


async def test_retry_after_is_ignored_on_other_statuses() -> None:
    wait, _ = await _wait_after(500, {"Retry-After": "120"})
    assert wait < 1.0


def test_parse_retry_after() -> None:
    assert parse_retry_after("30") == 30.0 and parse_retry_after(" 7 ") == 7.0
    assert (
        parse_retry_after(None) is None and parse_retry_after("1.5") is None and parse_retry_after("") is None
    )
