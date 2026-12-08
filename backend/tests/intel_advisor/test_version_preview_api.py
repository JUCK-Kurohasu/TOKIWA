"""GET /api/v1/intel/version-preview: the asset form's preview of the upstream version (audit #120)."""

from __future__ import annotations

import httpx


async def test_preview_shows_the_upstream_part(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    r = await client.get(
        "/api/v1/intel/version-preview", params={"version": "2.4.49-1"}, headers=admin_headers
    )
    assert r.status_code == 200
    assert r.json() == {
        "input": "2.4.49-1",
        "upstream": "2.4.49",
        "revision": "-1",
        "kind": "distro",
        "normalized": True,
    }
    r = await client.get(
        "/api/v1/intel/version-preview", params={"version": "5.3.17.RELEASE"}, headers=admin_headers
    )
    assert r.json()["upstream"] == "5.3.17" and r.json()["kind"] == "maven"


async def test_preview_leaves_pre_releases_and_semver_ecosystems_alone(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    for params in ({"version": "1.0.0-rc1"}, {"version": "1.0.0-1", "ecosystem": "npm"}, {"version": ""}):
        r = await client.get("/api/v1/intel/version-preview", params=params, headers=admin_headers)
        body = r.json()
        assert r.status_code == 200 and body["normalized"] is False and body["upstream"] == params["version"]
        assert body["revision"] is None and body["kind"] is None


async def test_preview_requires_login(client: httpx.AsyncClient) -> None:
    r = await client.get("/api/v1/intel/version-preview", params={"version": "1.0-1"})
    assert r.status_code == 401
