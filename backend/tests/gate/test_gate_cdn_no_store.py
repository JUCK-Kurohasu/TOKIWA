"""``gate.cdn_no_store`` (audit #211): CDN-targeted no-store next to the Gate's own ``Cache-Control: no-store``."""

from __future__ import annotations

import httpx
import pytest
from gate_helpers import CLIENT_IP, FakeServer, GateFactory, client_for

from tokiwa.config import GateSettings
from tokiwa.schemas.response import DecoyRoute

CDN_HEADERS = ("cdn-cache-control", "surrogate-control")


def test_off_by_default() -> None:
    """Without a CDN in front these headers would reach the client and single out the Gate's answers (#246)."""
    assert GateSettings().cdn_no_store is False


async def test_not_sent_by_default(make_gate: GateFactory, fake_server: FakeServer) -> None:
    fake_server.set_policy("v1", blocked=[CLIENT_IP])
    app, _gate = await make_gate()
    async with client_for(app) as c:
        r = await c.get("/")
    assert r.status_code == 403 and r.headers["cache-control"] == "no-store"
    assert not any(h in r.headers for h in CDN_HEADERS)


async def test_every_gate_answer_with_no_store_gets_them(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1", deceive=["198.51.100.0/24"], blocked=[CLIENT_IP])
    app, _gate = await make_gate(cdn_no_store=True, protected_paths=["/.env"])
    async with client_for(app) as c:
        blocked = await c.get("/")
    async with client_for(app, ip="198.51.100.66") as c:
        deceived = await c.get("/anything")  # the generic 404 decoy
        protected = await c.get("/.env")
    for r in (blocked, deceived, protected):
        assert r.headers.get_list("cache-control") == ["no-store"]
        assert r.headers["cdn-cache-control"] == "no-store"
        assert r.headers["surrogate-control"] == "no-store"
    # The protected path answers exactly like the generic 404 of a deceived client (no extra header tells them apart).
    assert sorted(deceived.headers.keys()) == sorted(protected.headers.keys())


async def test_a_decoys_own_cache_control_wins(make_gate: GateFactory, fake_server: FakeServer) -> None:
    decoy = DecoyRoute(
        asset_id="a",
        kind="decoy_path",
        path="/backup.sql",
        body="-- dump",
        headers={"Cache-Control": "private, max-age=0"},
    )
    fake_server.set_policy("v1", decoys=[decoy])
    app, _gate = await make_gate(cdn_no_store=True)
    async with client_for(app) as c:
        r = await c.get("/backup.sql")
    assert r.headers.get_list("cache-control") == ["private, max-age=0"]
    assert not any(h in r.headers for h in CDN_HEADERS)


async def test_upstream_answers_are_untouched(make_gate: GateFactory, fake_server: FakeServer) -> None:
    fake_server.set_policy("v1")
    app, _gate = await make_gate(cdn_no_store=True)
    async with client_for(app) as c:
        r = await c.get("/products")
    assert r.status_code == 200
    assert not any(h in r.headers for h in CDN_HEADERS)  # the CDN caches the real site as configured


@pytest.mark.parametrize(("exc", "status"), [(httpx.ConnectError("refused"), 502)])
async def test_upstream_failure_page_gets_them(
    make_gate: GateFactory, fake_server: FakeServer, exc: Exception, status: int
) -> None:
    def upstream_handler(request: httpx.Request) -> httpx.Response:
        raise exc

    fake_server.set_policy("v1")
    app, _gate = await make_gate(cdn_no_store=True, upstream_transport=httpx.MockTransport(upstream_handler))
    async with client_for(app) as c:
        r = await c.get("/checkout")
    assert r.status_code == status and r.headers["cdn-cache-control"] == "no-store"
