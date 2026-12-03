"""Audit #40 / #33: an API token can be bound to client networks, and its last client address is recorded.

The client address is ``request.client.host``: the TCP peer, or — only when uvicorn trusts the proxy
(``FORWARDED_ALLOW_IPS``, ProxyHeadersMiddleware) — the address in X-Forwarded-For.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from tokiwa.api.deps import client_allowed
from tokiwa.cli import _create_token
from tokiwa.schemas.system import ApiTokenCreate

EVENT = {"kind": "http", "dataset": "nginx.access", "source": {"ip": "203.0.113.5"}, "http": {"path": "/"}}


def _client(app: Any, peer: str) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(peer, 40000))
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


async def _ingest(c: httpx.AsyncClient, token: str, **headers: str) -> httpx.Response:
    return await c.post(
        "/api/v1/ingest/events", json={"events": [EVENT]}, headers={"X-Tokiwa-Token": token, **headers}
    )


async def test_bound_token_is_refused_outside_its_networks(
    app: FastAPI, admin_headers: dict[str, str]
) -> None:
    token = await _create_token("edge-agent", ["ingest"], allowed_cidrs=["10.9.0.0/16", "2001:db8::/48"])
    async with _client(app, "10.9.3.4") as c:
        assert (await _ingest(c, token)).status_code == 200
    async with _client(app, "192.0.2.50") as c:
        r = await _ingest(c, token)
        assert r.status_code == 403 and "address" in r.json()["detail"]
    async with _client(app, "2001:db8:0:1::7") as c:
        assert (await _ingest(c, token)).status_code == 200
    async with _client(app, "10.9.3.4") as c:
        tokens = (await c.get("/api/v1/tokens", headers=admin_headers)).json()
    row = next(t for t in tokens if t["name"] == "edge-agent")
    assert row["allowed_cidrs"] == ["10.9.0.0/16", "2001:db8::/48"]
    assert row["last_used_ip"] == "2001:db8:0:1::7"  # refused attempts do not count as use


async def test_behind_a_trusted_proxy_the_forwarded_client_is_checked(app: FastAPI) -> None:
    token = await _create_token("proxied-agent", ["ingest"], allowed_cidrs=["10.9.0.0/16"])
    proxied = ProxyHeadersMiddleware(app, trusted_hosts=["127.0.0.1"])  # what FORWARDED_ALLOW_IPS configures
    async with _client(proxied, "127.0.0.1") as c:
        assert (await _ingest(c, token, **{"X-Forwarded-For": "10.9.8.7"})).status_code == 200
        assert (await _ingest(c, token, **{"X-Forwarded-For": "198.51.100.9"})).status_code == 403
    async with _client(app, "127.0.0.1") as c:  # proxy not trusted: the proxy itself is the client
        assert (await _ingest(c, token, **{"X-Forwarded-For": "10.9.8.7"})).status_code == 403


async def test_unbound_token_works_from_anywhere(app: FastAPI, admin_headers: dict[str, str]) -> None:
    token = await _create_token("legacy-agent", ["ingest"])
    async with _client(app, "198.51.100.77") as c:
        assert (await _ingest(c, token)).status_code == 200


def test_cidr_validation_and_matching() -> None:
    body = ApiTokenCreate(name="x", allowed_cidrs=["10.1.2.3/8", "192.0.2.7", "10.0.0.0/8"])
    assert body.allowed_cidrs == ["10.0.0.0/8", "192.0.2.7/32"]
    with pytest.raises(ValueError):
        ApiTokenCreate(name="x", allowed_cidrs=["not-a-network"])
    with pytest.raises(ValueError):
        ApiTokenCreate(name="x", allowed_cidrs=[])
    assert client_allowed("::ffff:10.0.0.9", ["10.0.0.0/8"])  # IPv4-mapped peer
    assert not client_allowed(None, ["10.0.0.0/8"])
    assert not client_allowed("testclient", ["10.0.0.0/8"])
    assert client_allowed("anything", None)
