"""#228: a change of the LLM settings from the UI is a high-priority notification (who, which fields; never a value)."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from tokiwa.bus import bus
from tokiwa.db.models.response import NotificationChannelRow
from tokiwa.db.session import session_scope
from tokiwa.notify import service
from tokiwa.notify.render import render_llm_config_change
from tokiwa.schemas.common import Severity
from tokiwa.util import new_id, utcnow

HOOK = "https://hooks.example.com/tokiwa/SECRET"
KEY = "sk-ant-api03-NOTIFYME-0123456789-abcdefghij"


async def _webhook(min_severity: str = "high") -> None:
    async with session_scope() as s:
        s.add(
            NotificationChannelRow(
                id=new_id(),
                kind="webhook",
                name="hook",
                config={"url": HOOK},
                min_severity=min_severity,
                enabled=True,
                created_at=utcnow(),
            )
        )


def test_render_shows_names_and_masked_values_only() -> None:
    n = render_llm_config_change(
        actor="admin",
        action="update",
        changes={
            "anthropic_api_key": "set",
            "daily_budget_usd": "3.0",
            "openai_base_url": "https://llm.example/v1",
        },
    )
    assert n.kind == "config" and n.severity is Severity.HIGH and n.reliable and n.dedup_key is None
    assert "admin" in n.text and "anthropic_api_key: set" in n.text and "daily_budget_usd: 3.0" in n.text
    assert n.data["fields"] == ["anthropic_api_key", "daily_budget_usd", "openai_base_url"]


def test_render_cleans_the_actor_and_caps_the_list() -> None:
    n = render_llm_config_change(
        actor="evil‮\nname", action="reset", changes={f"f{i:02d}": "reverted" for i in range(30)}
    )
    assert "‮" not in n.text and "evil" in n.text
    assert "(+18)" in n.text
    assert n.data["action"] == "reset"


@pytest.mark.usefixtures("db")
async def test_handler_ignores_a_malformed_payload() -> None:
    await _webhook()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        await service.on_llm_config_changed("not a dict")
        assert route.call_count == 0
        await service.on_llm_config_changed({"actor": "a", "changes": "oops"})
        assert route.call_count == 1  # still reported (who), with no field list


async def test_put_llm_config_notifies_every_channel_without_the_key(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    await _webhook(min_severity="critical")  # the notice is "high": a critical-only channel does not get it
    await _webhook(min_severity="high")
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        r = await client.put(
            "/api/v1/llm/config",
            json={"daily_budget_usd": 4.0, "anthropic_api_key": KEY},
            headers=admin_headers,
        )
        assert r.status_code == 200, r.text
        await bus.drain()
        assert route.call_count == 1
        body = route.calls[0].request.content.decode()
    payload = json.loads(body)
    assert payload["kind"] == "config" and payload["severity"] == "high"
    assert payload["data"]["actor"] == "admin"
    assert payload["data"]["fields"] == ["anthropic_api_key", "daily_budget_usd"]
    assert "anthropic_api_key: set" in payload["text"]
    assert KEY not in body and "NOTIFYME" not in body


async def test_reset_is_reported_too(client: httpx.AsyncClient, admin_headers: dict[str, str]) -> None:
    await _webhook()
    # The setup PUT is itself a reported change: keep it inside the mock too, or its notice goes to the real
    # network (fails fast behind a refusing proxy, hangs until bus.drain's timeout on an open CI runner).
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        await client.put("/api/v1/llm/config", json={"daily_budget_usd": 4.0}, headers=admin_headers)
        await bus.drain()
        assert route.call_count == 1  # the update
        r = await client.delete("/api/v1/llm/config", headers=admin_headers)
        assert r.status_code == 200
        await bus.drain()
        assert route.call_count == 2  # ... and the reset
        payload = json.loads(route.calls[1].request.content.decode())
    assert payload["data"]["action"] == "reset" and payload["data"]["fields"] == ["daily_budget_usd"]


async def test_a_refused_change_is_not_reported(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    await _webhook()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(HOOK).mock(return_value=httpx.Response(204))
        r = await client.put(
            "/api/v1/llm/config", json={"openai_base_url": "http://169.254.169.254/"}, headers=admin_headers
        )
        assert r.status_code == 422
        await bus.drain()
        assert route.call_count == 0
