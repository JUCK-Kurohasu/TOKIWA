"""#93: unknown /api/* paths are JSON 404s (not the SPA shell), docs can be turned off, /health hides the version."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from tokiwa import __version__
from tokiwa.config import ServerSettings, Settings, get_settings, reset_settings_cache

INDEX = "<!doctype html><title>TOKIWA</title><div id=root></div>"


@pytest.fixture
def static_dir(tmp_path: Path) -> Path:
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text(INDEX)
    (root / "favicon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    (root / "assets" / "app.js").write_text("console.log('ok')")
    return root


@pytest.fixture
def settings(settings: Settings, static_dir: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    monkeypatch.setenv("TOKIWA_SERVER__STATIC_DIR", str(static_dir))
    reset_settings_cache()
    yield get_settings()


async def _client_for(monkeypatch: pytest.MonkeyPatch, **env: str) -> AsyncIterator[httpx.AsyncClient]:
    from tokiwa.api.app import create_app

    for key, value in env.items():
        monkeypatch.setenv(key, value)
    reset_settings_cache()
    app: FastAPI = create_app(run_jobs=False)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
            yield c


async def test_unknown_api_path_is_json_404(client: httpx.AsyncClient) -> None:
    for path in ("/api/v1/nonexistent", "/api/v1/alerts/x/y/z", "/api", "/api/", "/api/v2/anything"):
        r = await client.get(path)
        assert r.status_code == 404, (path, r.status_code)
        assert r.headers["content-type"].startswith("application/json"), path
        assert r.json() == {"detail": "Not Found"}


async def test_spa_still_serves_ui_routes_and_files(client: httpx.AsyncClient) -> None:
    for path in ("/", "/alerts", "/incidents/abc", "/apiary", "/redoc"):
        r = await client.get(path)
        assert r.status_code == 200, path
        assert r.text == INDEX, path
    assert "svg" in (await client.get("/favicon.svg")).text
    assert (await client.get("/assets/app.js")).status_code == 200


async def test_spa_traversal_still_blocked(client: httpx.AsyncClient) -> None:
    for path in ("/..%2f..%2fetc%2fpasswd", "/%2e%2e/%2e%2e/etc/passwd", "/..%5c..%5cetc%5cpasswd"):
        r = await client.get(path)
        assert "root:" not in r.text
        assert r.status_code in (200, 404)


async def test_docs_exposed_by_default_outside_prod(client: httpx.AsyncClient) -> None:
    assert (
        ServerSettings().expose_docs is None
    )  # automatic (audit #232): on outside env=prod (AGENTS.md links it)
    assert (await client.get("/api/docs")).status_code == 200
    assert (await client.get("/api/openapi.json")).status_code == 200
    # ReDoc is gone; /redoc is just a UI route of the SPA now.
    assert (await client.get("/redoc")).text == INDEX
    assert (await client.get("/docs/oauth2-redirect")).text == INDEX
    assert (await client.get("/api/docs/oauth2-redirect")).status_code == 200


async def test_docs_can_be_disabled(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    async for c in _client_for(monkeypatch, TOKIWA_SERVER__EXPOSE_DOCS="false"):
        for path in ("/api/docs", "/api/openapi.json", "/api/docs/oauth2-redirect"):
            r = await c.get(path)
            assert r.status_code == 404, path
            assert r.json() == {"detail": "Not Found"}
        assert (await c.get("/api/v1/health")).status_code == 200


async def test_docs_are_off_by_default_in_prod(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    """Audit #232: the image runs with env=prod, so a deployment does not map its API for scanners by default."""
    async for c in _client_for(monkeypatch, TOKIWA_ENV="prod"):
        for path in ("/api/docs", "/api/openapi.json"):
            assert (await c.get(path)).status_code == 404, path
        assert (await c.get("/api/v1/health")).status_code == 200


async def test_prod_can_still_opt_in_to_the_docs(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    async for c in _client_for(monkeypatch, TOKIWA_ENV="prod", TOKIWA_SERVER__EXPOSE_DOCS="true"):
        assert (await c.get("/api/docs")).status_code == 200


@pytest.mark.parametrize(
    ("env", "value", "expected"),
    [
        ("dev", None, True),
        ("test", None, True),
        ("prod", None, False),
        ("prod", True, True),
        ("dev", False, False),
    ],
)
def test_api_docs_exposed_resolution(env: str, value: bool | None, expected: bool) -> None:
    resolved = Settings(env=env, server=ServerSettings(expose_docs=value)).api_docs_exposed()  # type: ignore[arg-type]
    assert resolved is expected


async def test_health_hides_version_from_anonymous_callers(
    client: httpx.AsyncClient, admin_headers: dict[str, str], ingest_headers: dict[str, str]
) -> None:
    anon = await client.get("/api/v1/health")
    assert anon.status_code == 200
    assert anon.json() == {"status": "ok"}
    bad = await client.get("/api/v1/health", headers={"Authorization": "Bearer not-a-jwt"})
    assert bad.status_code == 200 and bad.json() == {"status": "ok"}
    api_token = await client.get(
        "/api/v1/health", headers={"Authorization": f"Bearer {ingest_headers['X-Tokiwa-Token']}"}
    )
    assert api_token.json() == {"status": "ok"}
    signed_in = (await client.get("/api/v1/health", headers=admin_headers)).json()
    assert {k: signed_in[k] for k in ("status", "version")} == {"status": "ok", "version": __version__}
    assert signed_in["checks"]["sigma"]["status"] == "ok"  # component checks: signed-in only (#177)


async def test_auth_status_does_not_reveal_the_version(client: httpx.AsyncClient) -> None:
    """#232: /auth/status is public (the login page needs it); the version is for signed-in users (/health)."""
    status = (await client.get("/api/v1/auth/status")).json()
    assert status["version"] is None and __version__ not in str(status)
    assert status["setup_required"] is True


async def test_cors_allows_the_ui_origin_without_credentials_mode(client: httpx.AsyncClient) -> None:
    """#232: the JWT travels in the Authorization header, so cross-origin requests need no cookies."""
    r = await client.options(
        "/api/v1/alerts",
        headers={
            "Origin": "http://localhost:5173",  # server.cors_origins default (vite dev server)
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "authorization" in r.headers["access-control-allow-headers"].lower()
    assert "access-control-allow-credentials" not in r.headers
    other = await client.options(
        "/api/v1/alerts",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in other.headers
