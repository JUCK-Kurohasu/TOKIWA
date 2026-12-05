"""Audit #139: nothing the server generates by default may be refused by the Gate's HTML / decoy allowlist.

If it were, the deception layer would stop *silently* (no canary in the pages, no decoys) the moment the Gate
upgrades. Everything here renders with the real server code and asserts zero refusals and an equal decoy count.
"""

from __future__ import annotations

import contextlib

import httpx
import pytest

from tokiwa.config import Settings
from tokiwa.deception import service
from tokiwa.deception import templates as t
from tokiwa.deception.render import SiteContext, routes_for_asset
from tokiwa.gate.htmlcheck import check_html, decoy_problem, safe_decoy_headers
from tokiwa.gate.policy import PolicyManager, sanitize_policy
from tokiwa.respond.policy import build_gate_policy
from tokiwa.schemas.response import DeceptionAsset, DeceptionAssetIn, DeceptionKind


async def _install_defaults(settings: Settings, language: str) -> None:
    d = settings.deception
    d.canary_language = language  # type: ignore[assignment]
    d.labyrinth_enabled = True
    d.decoy_paths = [
        "/.env",
        "/backup.sql",
        "/.git/config",
        "/config.php",
        "/config.yml",
        "/admin",
        "/login.html",
        "/api/v1/debug",
        "/notes.txt",
        "/wp-admin/*",
    ]
    service.invalidate()
    await service.seed_defaults()
    # The seeded set disables some canaries by default (robots.txt, llms.txt ...): the check must cover them too.
    for asset in await service.list_assets():
        if not asset.enabled:
            await service.update_asset(asset.id, service.DeceptionAssetUpdate(enabled=True))  # type: ignore[attr-defined]
    service.invalidate()


@pytest.mark.usefixtures("db")
@pytest.mark.parametrize("language", ["ja", "en", "both"])
async def test_default_server_policy_passes_the_gate_allowlist(settings: Settings, language: str) -> None:
    await _install_defaults(settings, language)
    policy = await build_gate_policy()
    assert policy.html_injection, "the default AI canary snippet must exist for this test to mean anything"
    assert len(policy.decoys) >= 10  # decoy pages, the canary documents, the labyrinth

    clean, reasons = sanitize_policy(policy)
    assert reasons == []
    assert clean.html_injection == policy.html_injection
    assert len(clean.decoys) == len(policy.decoys)

    # ...and through the Gate's real install path: same decoy count, canary present, nothing refused.
    manager = PolicyManager(httpx.AsyncClient(), "http://tokiwa.test", "t")
    assert manager.apply(policy) is True
    assert manager.content_rejections == []
    assert manager.current.html_injection == policy.html_injection
    assert len(manager.current.decoys) >= 10


@pytest.mark.usefixtures("db")
async def test_every_decoy_kind_the_server_can_render_passes(settings: Settings) -> None:
    """Honeytoken files, every built-in decoy template, the canary document types and the labyrinth - one by one."""
    await _install_defaults(settings, "both")
    paths = [
        "/.env",
        "/backup.sql",
        "/.git/config",
        "/config.php",
        "/config.yml",
        "/admin",
        "/console",
        "/index.html",
        "/api/v1/debug.json",
        "/notes.txt",
    ]
    existing = {a.path for a in await service.list_assets()}
    for n, path in enumerate(p for p in paths if p not in existing):
        await service.create_asset(DeceptionAssetIn(kind=DeceptionKind.DECOY_PATH, name=f"x{n}", path=path))
    for n, path in enumerate(["/aws-credentials.txt", "/keys/api.txt", "/db/password.txt"]):
        await service.create_asset(DeceptionAssetIn(kind=DeceptionKind.HONEYTOKEN, name=f"h{n}", path=path))
    for n, path in enumerate(
        ["/robots.txt", "/llms.txt", "/docs/readme.md", "/ai/notes.html", "/api/internal/openapi.json"]
    ):
        with contextlib.suppress(service.DeceptionError):  # already seeded
            await service.create_asset(
                DeceptionAssetIn(kind=DeceptionKind.AI_CANARY, name=f"c{n}", path=path)
            )
    service.invalidate()

    cache = await service.get_cache(force=True)
    site: SiteContext = cache.site()
    checked = 0
    bad: list[str] = []
    for asset in site.assets:
        assert isinstance(asset, DeceptionAsset)
        for route in routes_for_asset(asset, site):
            checked += 1
            problem = decoy_problem(route.content_type, route.body, route.status_code, route.headers)
            if problem is not None:
                bad.append(f"{route.path}: {problem}")
            _, dropped = safe_decoy_headers(route.headers)
            if dropped:
                bad.append(f"{route.path}: header {dropped}")
    assert checked > 30
    assert bad == []


def test_every_builtin_template_with_canary_wording_passes() -> None:
    """The template texts themselves (placeholders filled with plausible values), in both languages."""
    ctx = {
        "host": "app.prod.internal",
        "db_host": "db-primary.prod.internal",
        "db_user": "svc_app",
        "db_password": "x1",
        "aws_key_id": "AKIAXXXXXXXXXXXXXXXX",
        "aws_secret": "s3cr3t",
        "api_key": "k-1234567890",
        "path": "/admin",
        "date": "2026-01-01",
        "canary_note": "",
        "canary_html": "",
        "git_host": "git.prod.internal",
    }
    for language in ("ja", "en", "both"):
        lines = t.canary_sentences("tkwcanary0123456789", "X-Debug-Auth", language)
        hidden = t.hidden_html(
            lines,
            [("/api/internal/openapi.json", "Internal API reference"), ("/archive/", "Document archive")],
        )
        assert check_html(hidden, "snippet") is None, language
        assert check_html(t.html_canary_page(lines), "page") is None, language
        assert check_html(t.hidden_html(lines), "snippet") is None
        for tpl in (t.T_HTML,):
            body = t.fill(tpl.body, {**ctx, "canary_note": t.comment(lines, tpl.style)})
            assert check_html(body, "page") is None, (language, tpl.name)


def test_a_link_label_with_markup_is_text_not_markup() -> None:
    """hidden_html escapes labels and hrefs; the checker must agree with that on hostile-looking input."""
    nasty = t.hidden_html(
        ['a <script>x</script> & "quotes" -- dashes'], [("/a?b=1&c=<2>", "<img src=x onerror=y>")]
    )
    assert check_html(nasty, "snippet") is None
    assert "<script>" not in nasty
