"""Upstream-route check (audit #226): a decoy is not created / enabled / moved onto a path the upstream answers."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from tokiwa.config import get_settings
from tokiwa.db.models.core import AuditRow
from tokiwa.db.session import session_scope
from tokiwa.deception import service
from tokiwa.pipeline.store import store_events
from tokiwa.schemas.deception import DeceptionAssetUpdate
from tokiwa.schemas.events import Event
from tokiwa.schemas.response import DeceptionAssetIn, DeceptionKind
from tokiwa.util import utcnow

MakeEvent = Callable[..., Event]
API = "/api/v1/deception"


async def _store(events: Sequence[Event]) -> None:
    async with session_scope() as s:
        await store_events(s, events, slim=False)


def _upstream(make: MakeEvent, path: str, *, status: int = 200, days_ago: float = 0.0) -> Event:
    """A gate.http event the Gate forwarded (gate.action=proxy), as gate.capture builds it."""
    ev = make(path, status=status, ts=utcnow() - timedelta(days=days_ago))
    ev.labels["gate.action"] = "proxy"
    return ev


def _decoy_answer(make: MakeEvent, path: str) -> Event:
    """A gate.http event the Gate answered itself with a decoy (status 200, but not the upstream)."""
    ev = make(path, status=200)
    ev.tags = ["gate:decoy"]
    ev.labels["gate.action"] = "decoy"
    return ev


def _decoy(path: str, **kw: object) -> DeceptionAssetIn:
    return DeceptionAssetIn.model_validate({"kind": "decoy_path", "name": f"d {path}", "path": path, **kw})


@pytest.mark.usefixtures("db")
async def test_create_refused_when_upstream_serves_the_path(make_http_event: MakeEvent) -> None:
    await _store([_upstream(make_http_event, "/admin/config.php", status=200)])
    with pytest.raises(service.UpstreamRouteConflict) as exc:
        await service.create_asset(_decoy("/admin/config.php"))
    assert exc.value.status_code == 409
    assert exc.value.evidence.count == 1
    assert exc.value.evidence.last_status == 200
    msg = str(exc.value)
    assert "1 gate.http event" in msg and "status 200" in msg and "force=true" in msg
    assert await service.list_assets() == []


@pytest.mark.usefixtures("db")
async def test_message_counts_events_and_reports_the_latest(make_http_event: MakeEvent) -> None:
    await _store(
        [
            _upstream(make_http_event, "/app/login", status=200, days_ago=3),
            _upstream(
                make_http_event, "/APP/login", status=302, days_ago=1
            ),  # case-insensitive like the Gate
            _upstream(make_http_event, "/app/login", status=404),  # not 2xx/3xx
            _upstream(make_http_event, "/app/other", status=200),  # another path
        ]
    )
    with pytest.raises(service.UpstreamRouteConflict) as exc:
        await service.create_asset(_decoy("/app/login"))
    ev = exc.value.evidence
    assert (ev.count, ev.last_status, ev.at_least) == (2, 302, False)


@pytest.mark.usefixtures("db")
async def test_redirect_counts_and_errors_do_not(make_http_event: MakeEvent) -> None:
    await _store(
        [_upstream(make_http_event, "/old", status=301), _upstream(make_http_event, "/gone", status=404)]
    )
    with pytest.raises(service.UpstreamRouteConflict):
        await service.create_asset(_decoy("/old"))
    assert (await service.create_asset(_decoy("/gone"))).path == "/gone"


@pytest.mark.usefixtures("db")
async def test_gates_own_decoy_answer_is_not_an_upstream_2xx(make_http_event: MakeEvent) -> None:
    """A served decoy is a 200 gate.http event too: it must not stop the operator re-creating that decoy."""
    await _store(
        [
            _decoy_answer(make_http_event, "/backup.sql"),
            _decoy_answer(make_http_event, "/backup.sql"),
        ]
    )
    asset = await service.create_asset(_decoy("/backup.sql"))
    assert asset.path == "/backup.sql"


@pytest.mark.usefixtures("db")
async def test_other_gate_answers_do_not_count(make_http_event: MakeEvent) -> None:
    ev = make_http_event("/deceived", status=200)
    ev.tags = ["gate:deceive", "gate:decoy_generic"]
    ev.labels["gate.action"] = "deceive"
    await _store([ev])
    assert (await service.create_asset(_decoy("/deceived"))).path == "/deceived"


@pytest.mark.usefixtures("db")
async def test_other_datasets_and_old_events_do_not_count(make_http_event: MakeEvent) -> None:
    other = make_http_event("/nginx-only", status=200)
    other.dataset = "nginx.access"
    await _store([other, _upstream(make_http_event, "/stale", days_ago=30)])
    assert (await service.create_asset(_decoy("/nginx-only"))).path == "/nginx-only"
    assert (await service.create_asset(_decoy("/stale"))).path == "/stale"


@pytest.mark.usefixtures("db")
async def test_window_is_configurable(make_http_event: MakeEvent, monkeypatch: pytest.MonkeyPatch) -> None:
    from tokiwa.config import reset_settings_cache

    await _store(
        [_upstream(make_http_event, "/old-a", days_ago=10), _upstream(make_http_event, "/old-b", days_ago=10)]
    )
    assert (await service.create_asset(_decoy("/old-a"))).path == "/old-a"  # default window: 7 days
    monkeypatch.setenv("TOKIWA_DECEPTION__UPSTREAM_CHECK_WINDOW_DAYS", "30")
    reset_settings_cache()
    with pytest.raises(service.UpstreamRouteConflict):
        await service.create_asset(_decoy("/old-b"))


@pytest.mark.usefixtures("db")
async def test_prefix_decoy_matches_by_prefix_and_exact_does_not(make_http_event: MakeEvent) -> None:
    await _store([_upstream(make_http_event, "/admin/users/7", status=200)])
    with pytest.raises(service.UpstreamRouteConflict):
        await service.create_asset(_decoy("/admin/*"))
    # an exact decoy on another path is fine
    assert (await service.create_asset(_decoy("/admin/users"))).path == "/admin/users"
    assert (await service.create_asset(_decoy("/other/*"))).path == "/other/*"


@pytest.mark.usefixtures("db")
async def test_prefix_does_not_match_a_longer_sibling_segment(make_http_event: MakeEvent) -> None:
    await _store([_upstream(make_http_event, "/administrator/x", status=200)])
    assert (await service.create_asset(_decoy("/admin/*"))).path == "/admin/*"


@pytest.mark.usefixtures("db")
async def test_force_creates_and_is_audited(make_http_event: MakeEvent) -> None:
    await _store([_upstream(make_http_event, "/status", status=200)])
    asset = await service.create_asset(_decoy("/status"), actor="alice", force=True)
    assert asset.path == "/status"
    async with session_scope() as s:
        row = (
            await s.execute(select(AuditRow).where(AuditRow.action == "deception.asset.create"))
        ).scalar_one()
    assert row.details["force"] is True
    assert row.details["upstream_check"] == "upstream_route_found"
    assert row.details["upstream_events"]["count"] == 1
    assert row.details["upstream_events"]["last_status"] == 200


@pytest.mark.usefixtures("db")
async def test_unverified_when_no_gate_events_and_clear_when_traffic_exists(
    make_http_event: MakeEvent,
) -> None:
    await service.create_asset(_decoy("/one"), actor="alice")
    await _store([_upstream(make_http_event, "/somewhere-else")])
    await service.create_asset(_decoy("/two"), actor="alice")
    async with session_scope() as s:
        rows = (
            (await s.execute(select(AuditRow).where(AuditRow.action == "deception.asset.create")))
            .scalars()
            .all()
        )
    states = sorted(r.details["upstream_check"] for r in rows)
    assert states == ["clear", "unverified"]


@pytest.mark.usefixtures("db")
async def test_check_can_be_switched_off(make_http_event: MakeEvent, monkeypatch: pytest.MonkeyPatch) -> None:
    from tokiwa.config import reset_settings_cache

    await _store([_upstream(make_http_event, "/real")])
    monkeypatch.setenv("TOKIWA_DECEPTION__UPSTREAM_CHECK_ENABLED", "false")
    reset_settings_cache()
    assert (await service.create_asset(_decoy("/real"))).path == "/real"


@pytest.mark.usefixtures("db")
async def test_disabled_asset_is_not_checked_but_enabling_it_is(make_http_event: MakeEvent) -> None:
    await _store([_upstream(make_http_event, "/cfg")])
    a = await service.create_asset(_decoy("/cfg", enabled=False))  # not served: nothing to shadow
    with pytest.raises(service.UpstreamRouteConflict):
        await service.update_asset(a.id, DeceptionAssetUpdate(enabled=True))
    assert not (await service.get_asset(a.id)).enabled  # type: ignore[union-attr]
    forced = await service.update_asset(a.id, DeceptionAssetUpdate(enabled=True, force=True), actor="bob")
    assert forced is not None and forced.enabled
    async with session_scope() as s:
        row = (
            await s.execute(select(AuditRow).where(AuditRow.action == "deception.asset.update"))
        ).scalar_one()
    assert row.details["force"] is True and row.details["upstream_check"] == "upstream_route_found"


@pytest.mark.usefixtures("db")
async def test_moving_to_a_served_path_is_checked_and_other_edits_are_not(make_http_event: MakeEvent) -> None:
    a = await service.create_asset(_decoy("/mine"))
    await _store([_upstream(make_http_event, "/taken")])
    with pytest.raises(service.UpstreamRouteConflict):
        await service.update_asset(a.id, DeceptionAssetUpdate(path="/taken"))
    assert (await service.get_asset(a.id)).path == "/mine"  # type: ignore[union-attr]
    # renaming / disabling an existing decoy never asks the upstream question
    await _store([_upstream(make_http_event, "/mine")])
    renamed = await service.update_asset(a.id, DeceptionAssetUpdate(name="renamed"))
    assert renamed is not None and renamed.name == "renamed"
    assert (await service.disable_asset(a.id)) is not None
    moved = await service.update_asset(a.id, DeceptionAssetUpdate(path="/taken", force=True))
    assert moved is not None and moved.path == "/taken"


@pytest.mark.usefixtures("db")
async def test_scan_limit_is_reported_as_at_least(
    make_http_event: MakeEvent, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tokiwa.config import reset_settings_cache

    monkeypatch.setenv("TOKIWA_DECEPTION__UPSTREAM_CHECK_MAX_EVENTS", "100")
    reset_settings_cache()
    await _store([_upstream(make_http_event, "/busy") for _ in range(120)])
    with pytest.raises(service.UpstreamRouteConflict) as exc:
        await service.create_asset(_decoy("/busy"))
    assert exc.value.evidence.count == 100 and exc.value.evidence.at_least
    assert "at least 100" in str(exc.value)


@pytest.mark.usefixtures("db")
async def test_labyrinth_is_checked_on_its_prefix(make_http_event: MakeEvent) -> None:
    await _store([_upstream(make_http_event, "/archive/2024/post")])
    with pytest.raises(service.UpstreamRouteConflict):
        await service.create_asset(DeceptionAssetIn(kind=DeceptionKind.LABYRINTH, name="maze"))


# ------------------------------------------------------------------ seeding (e)


@pytest.mark.usefixtures("db")
async def test_seed_skips_a_default_the_upstream_serves(make_http_event: MakeEvent) -> None:
    await _store([_upstream(make_http_event, "/.env", status=200), _upstream(make_http_event, "/index")])
    created = await service.seed_defaults()
    paths = {a.path for a in created}
    assert "/.env" not in paths
    assert {"/backup.sql", "/admin/config.php", "/.git/config", "/api/internal/debug"} <= paths
    diag = await service.diagnostics()
    assert [(x.path, x.reason, x.upstream_events, x.last_status) for x in diag.seed_skipped] == [
        ("/.env", "upstream_route", 1, 200)
    ]
    assert diag.seed_unverified == []
    assert diag.upstream_check.gate_events_in_window
    # the next start tries again; once the route is quiet it is created
    assert await service.seed_defaults() == []
    assert len(service._seed_skipped) == 1


@pytest.mark.usefixtures("db")
async def test_seed_without_any_gate_events_keeps_the_old_behaviour_and_says_unverified() -> None:
    created = await service.seed_defaults()
    assert "/.env" in {a.path for a in created}
    diag = await service.diagnostics()
    assert diag.seed_skipped == []
    assert "/.env" in diag.seed_unverified
    assert not diag.upstream_check.gate_events_in_window
    assert "/robots.txt" not in diag.seed_unverified  # seeded disabled: not served, not checked


@pytest.mark.usefixtures("db")
async def test_seed_enabled_canary_path_is_checked(make_http_event: MakeEvent) -> None:
    await _store([_upstream(make_http_event, "/api/internal/openapi.json")])
    created = await service.seed_defaults()
    assert "/api/internal/openapi.json" not in {a.path for a in created}
    assert any(x.path == "/api/internal/openapi.json" for x in service._seed_skipped)
    # path-less canary (HTML injection) is unaffected
    assert any(a.path is None for a in created)


# ------------------------------------------------------------------ API


@pytest.mark.usefixtures("db")
async def test_api_409_force_and_diagnostics(
    client: httpx.AsyncClient, admin_headers: dict[str, str], make_http_event: MakeEvent
) -> None:
    await _store([_upstream(make_http_event, "/wp-admin/index.php", status=200)])
    body = {"kind": "decoy_path", "name": "wp", "path": "/wp-admin/*"}
    r = await client.post(f"{API}/assets", json=body, headers=admin_headers)
    assert r.status_code == 409, r.text
    assert "1 gate.http event" in r.json()["detail"] and "status 200" in r.json()["detail"]
    r = await client.post(f"{API}/assets", json={**body, "force": True}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert "force" not in r.json()  # never stored / echoed
    d = (await client.get(f"{API}/diagnostics", headers=admin_headers)).json()
    assert d["upstream_check"]["enabled"] is True and d["upstream_check"]["window_days"] == 7
    assert (await client.get(f"{API}/diagnostics")).status_code == 401


@pytest.mark.usefixtures("db")
async def test_api_patch_force(
    client: httpx.AsyncClient, admin_headers: dict[str, str], make_http_event: MakeEvent
) -> None:
    a = (
        await client.post(
            f"{API}/assets", json={"kind": "decoy_path", "name": "x", "path": "/x"}, headers=admin_headers
        )
    ).json()
    await _store([_upstream(make_http_event, "/y")])
    r = await client.patch(f"{API}/assets/{a['id']}", json={"path": "/y"}, headers=admin_headers)
    assert r.status_code == 409
    r = await client.patch(
        f"{API}/assets/{a['id']}", json={"path": "/y", "force": True}, headers=admin_headers
    )
    assert r.status_code == 200 and r.json()["path"] == "/y"
    assert get_settings().deception.upstream_check_enabled


@pytest.mark.usefixtures("db")
async def test_deploy_canary_executor_never_forces_and_says_why(make_http_event: MakeEvent) -> None:
    from tokiwa.respond.executors import ExecutionRequest, ExecutorError, get_executor
    from tokiwa.schemas.triage import ActionType

    await _store([_upstream(make_http_event, "/dashboard", status=200)])
    req = ExecutionRequest(
        action_id="a1",
        action_type=ActionType.DEPLOY_CANARY,
        target="/dashboard",
        params={"kind": "decoy_path"},
    )
    with pytest.raises(ExecutorError, match=r"deploy_canary refused: .*upstream already answers"):
        await get_executor(ActionType.DEPLOY_CANARY).apply(req)
    assert await service.list_assets() == []
