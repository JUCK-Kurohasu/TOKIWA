"""Audit #233: honeytoken / canary values stay out of the Gate policy when ``deception.gate_derive_key`` is set.

Acceptance: a stolen ``gate``-scoped token reads the policy but learns no value; the Gate derives the values itself and the
server derives the same ones, so ingest -> ``deception.trip`` still works.
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from tokiwa.api.routes.health import system_checks
from tokiwa.cli import _create_token
from tokiwa.config import ConfigError, Settings
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.deception import service
from tokiwa.deception.gate_derive import (
    GateDeriveError,
    check,
    derive_value,
    fingerprint,
    has_placeholder,
    load_gate_keys,
    parse_key,
    placeholder,
    substitute,
)
from tokiwa.deception.policy import build_gate_decoys
from tokiwa.deception.tokens import Slot, derive_keys, honey_values
from tokiwa.schemas.response import DeceptionAssetIn, DeceptionKind

KEY = "ab" * 32
OTHER = "cd" * 32
OLD = "ef" * 32


def _enable(settings: Settings, key: str | None = KEY, old: str | None = None) -> None:
    settings.deception.gate_derive_key = SecretStr(key) if key else None
    settings.deception.gate_derive_old_keys = SecretStr(old) if old else None
    service.invalidate()


async def _gate_token_policy(client: httpx.AsyncClient) -> tuple[str, dict[str, Any]]:
    """The policy as a holder of a gate-scoped token sees it (raw body text, parsed)."""
    token = await _create_token("stolen-gate", ["ingest", "gate"])
    r = await client.get("/api/v1/gate/policy", headers={"X-Tokiwa-Token": token})
    assert r.status_code == 200
    return r.text, r.json()


# ------------------------------------------------------------------------------------------------ derivation


def test_values_are_deterministic_keyed_and_slot_separated() -> None:
    k = parse_key(KEY)
    a = derive_value(k, "asset1", Slot.CANARY)
    assert a == derive_value(k, "asset1", Slot.CANARY)
    assert a != derive_value(parse_key(OTHER), "asset1", Slot.CANARY)
    assert a != derive_value(k, "asset2", Slot.CANARY)
    assert a.startswith("dbg_") and len(a) == 28
    assert derive_value(k, "asset1", Slot.AWS_KEY_ID).startswith("AKIA")
    assert len(derive_value(k, "asset1", Slot.AWS_KEY_ID)) == 24
    assert len({derive_value(k, "asset1", s) for s in Slot}) == len(Slot)


def test_fingerprint_is_short_and_not_the_key() -> None:
    fp = fingerprint(parse_key(KEY))
    assert re.fullmatch(r"[0-9a-f]{8}", fp)
    assert fp != fingerprint(parse_key(OTHER))
    assert KEY not in fp


def test_substitute_resolves_every_placeholder() -> None:
    k = parse_key(KEY)
    text = f"x {placeholder(Slot.CANARY, 'abc')} y {placeholder(Slot.DB_USER, 'abc')}"
    out = substitute(text, k)
    assert not has_placeholder(out)
    assert derive_value(k, "abc", Slot.CANARY) in out and derive_value(k, "abc", Slot.DB_USER) in out


@pytest.mark.parametrize("bad", ["", "zz" * 16, "ab" * 8, "abc", "ab" * 15 + "a"])
def test_unusable_keys_are_refused_without_echoing_them(bad: str) -> None:
    with pytest.raises(GateDeriveError) as exc:
        parse_key(bad)
    assert bad not in str(exc.value) or bad == ""


def test_load_gate_keys_reports_the_setting_name_never_the_value(settings: Settings) -> None:
    assert load_gate_keys(settings.deception) is None
    settings.deception.gate_derive_key = SecretStr("not-hex-but-secret")
    with pytest.raises(GateDeriveError) as exc:
        load_gate_keys(settings.deception)
    assert "gate_derive_key" in str(exc.value) and "secret" not in str(exc.value)
    settings.deception.gate_derive_key = SecretStr(KEY)
    settings.deception.gate_derive_old_keys = SecretStr(f"{OLD}, {OTHER}\n{KEY}")
    keys = load_gate_keys(settings.deception)
    assert keys is not None and keys.active == parse_key(KEY)
    assert keys.old == (parse_key(OLD), parse_key(OTHER))  # the active key is not repeated


# ------------------------------------------------------------------------------------------------ the policy


@pytest.mark.usefixtures("db")
async def test_default_mode_still_puts_the_values_in_the_policy(
    settings: Settings, client: httpx.AsyncClient
) -> None:
    """Contrast / documentation of the default: without a key the policy holds the values (and says nothing else)."""
    await service.seed_defaults()
    canary = next(a for a in await service.list_assets() if a.kind == DeceptionKind.AI_CANARY and not a.path)
    text, policy = await _gate_token_policy(client)
    assert canary.token and canary.token in text
    assert policy["honey_derivation"] is None


@pytest.mark.usefixtures("db")
async def test_stolen_gate_token_learns_no_value(settings: Settings, client: httpx.AsyncClient) -> None:
    """The acceptance criterion: with the key set, nothing the policy holds is a honeytoken / canary value."""
    _enable(settings)
    await service.seed_defaults()
    honey = await service.create_asset(
        DeceptionAssetIn(kind=DeceptionKind.HONEYTOKEN, name="aws key", path="/aws.txt")
    )
    await service.create_asset(DeceptionAssetIn(kind=DeceptionKind.LABYRINTH, name="maze"))
    settings.deception.labyrinth_enabled = True
    service.invalidate()
    text, policy = await _gate_token_policy(client)

    assert policy["decoys"] and policy["html_injection"]
    derivation = policy["honey_derivation"]
    assert derivation["key_fingerprint"] == fingerprint(parse_key(KEY)) and derivation["version"] == 1
    assert KEY not in text

    # every value that exists for any asset: the stored token, what the old (#68) server key derives from it, and what
    # the Gate derives. None of them may be readable from the policy.
    forbidden: set[str] = set()
    for a in await service.list_assets():
        for key in derive_keys():
            forbidden |= set(honey_values(DeceptionKind(a.kind), a.token or "", key).values())
        forbidden |= {derive_value(parse_key(KEY), a.id, s) for s in Slot}
    assert honey.token in forbidden
    leaked = sorted(v for v in forbidden if v and v in text)
    assert leaked == []
    assert "{{HONEY:canary:" in text  # the placeholders are what is left
    # paths too: the landing route is /api/internal/<placeholder>*
    assert any(r["path"].startswith("/api/internal/{{HONEY:canary:") for r in policy["decoys"])


@pytest.mark.usefixtures("db")
async def test_policy_version_follows_the_key(settings: Settings, client: httpx.AsyncClient) -> None:
    _enable(settings)
    await service.seed_defaults()
    _, p1 = await _gate_token_policy(client)
    _enable(settings, OTHER)
    _, p2 = await _gate_token_policy(client)
    assert p1["version"] != p2["version"]  # a key change (new fingerprint) reaches running Gates


@pytest.mark.usefixtures("db")
async def test_invalid_key_serves_no_decoys_and_never_the_values(
    settings: Settings, client: httpx.AsyncClient
) -> None:
    _enable(settings, "this is not hex")
    await service.seed_defaults()
    canary = next(a for a in await service.list_assets() if a.kind == DeceptionKind.AI_CANARY and not a.path)
    text, policy = await _gate_token_policy(client)
    assert policy["decoys"] == [] and policy["html_injection"] is None and policy["honey_derivation"] is None
    assert canary.token and canary.token not in text
    assert await build_gate_decoys() == ([], None)


# ------------------------------------------------------------------------------------------------ ingest -> trip


@pytest.mark.usefixtures("db")
async def test_derived_values_trip_through_ingest(
    settings: Settings,
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    make_http_event: Any,
) -> None:
    """What the Gate derives (here: derived independently from the placeholders) is what the server detects."""
    _enable(settings)
    await service.seed_defaults()
    assets = {a.path: a for a in await service.list_assets() if a.path}
    env, canary_asset = (
        assets["/.env"],
        next(a for a in await service.list_assets() if a.kind == DeceptionKind.AI_CANARY and not a.path),
    )
    k = parse_key(KEY)
    gate_canary = derive_value(k, canary_asset.id, Slot.CANARY)
    gate_db_user = derive_value(k, env.id, Slot.DB_USER)

    # the Gate side materialises the policy it was given; the body it serves holds exactly these values
    _, policy = await _gate_token_policy(client)
    body = next(r["body"] for r in policy["decoys"] if r["path"] == "/.env")
    assert placeholder(Slot.DB_USER, env.id) in body
    assert gate_db_user in substitute(body, k)
    snippet = substitute(policy["html_injection"], k)
    assert gate_canary in snippet

    header_follow = make_http_event("/api/orders", ip="203.0.113.31", headers={"X-Debug-Auth": gate_canary})
    db_login = make_http_event("/login", method="POST", body=f"username={gate_db_user}", ip="203.0.113.32")
    r = await client.post(
        "/api/v1/ingest/events",
        json={"events": [header_follow.model_dump(mode="json"), db_login.model_dump(mode="json")]},
        headers=ingest_headers,
    )
    assert r.status_code == 200
    async with session_scope() as sess:
        rows = (
            (await sess.execute(select(AlertRow).where(AlertRow.id.in_(r.json()["alert_ids"]))))
            .scalars()
            .all()
        )
    alerts = {a.source_ip: a for a in rows if a.detector == "deception.trip"}
    followed, honeytoken = alerts["203.0.113.31"], alerts["203.0.113.32"]
    assert (followed.category, followed.severity) == ("ai_agent", "critical")
    assert (honeytoken.category, honeytoken.severity) == ("deception", "critical")
    assert "deception:honeytoken" in honeytoken.tags


@pytest.mark.usefixtures("db")
async def test_retired_gate_keys_keep_tripping_and_other_keys_do_not(settings: Settings) -> None:
    _enable(settings, KEY, old=OLD)
    await service.seed_defaults()
    asset = next(a for a in await service.list_assets() if a.path == "/.env")
    index = await service.get_index()
    for key in (KEY, OLD):
        v = derive_value(parse_key(key), asset.id, Slot.CANARY)
        assert index.tokens[v].asset.id == asset.id
    assert derive_value(parse_key(OTHER), asset.id, Slot.CANARY) not in index.tokens


@pytest.mark.usefixtures("db")
async def test_preview_shows_what_the_gate_will_serve(settings: Settings) -> None:
    _enable(settings)
    await service.seed_defaults()
    asset = next(a for a in await service.list_assets() if a.path == "/.env")
    pv = await service.preview_asset(asset.id)
    assert pv is not None and not has_placeholder(pv.body)
    k = parse_key(KEY)
    assert derive_value(k, asset.id, Slot.DB_PASSWORD) in pv.body
    routes, _html = await build_gate_decoys()
    assert all(has_placeholder(r.body) for r in routes if r.path == "/.env")


# ------------------------------------------------------------------------------------------------ health


def test_health_check_states(settings: Settings) -> None:
    assert check()["status"] == "warning" and check()["mode"] == "values_in_policy"
    settings.deception.gate_derive_key = SecretStr(KEY)
    c = check()
    assert (
        c["status"] == "ok" and c["mode"] == "derived" and c["key_fingerprint"] == fingerprint(parse_key(KEY))
    )
    assert KEY not in json.dumps(c)
    settings.deception.gate_derive_key = SecretStr("nope")
    assert check()["status"] == "degraded" and "nope" not in json.dumps(check())
    settings.deception.enabled = False
    assert check() == {"status": "ok", "mode": "off"}


def test_system_checks_carry_it(settings: Settings) -> None:
    checks = system_checks(admin=False)
    assert checks["deception_policy"]["mode"] == "values_in_policy"


# ------------------------------------------------------------------------------------------------ unusable key at startup


def test_strict_config_refuses_to_start_with_an_unusable_key(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Decision 2026-12-09 (要判断 1 -> D): TOKIWA_STRICT_CONFIG=1 refuses, like the Gate; otherwise it only reports."""
    _enable(settings, key="nope-not-hex")
    with caplog.at_level("ERROR"):
        service._warn_gate_values(settings)  # default: runs, says so
    assert "gate_derive_key is unusable" in caplog.text and "nope-not-hex" not in caplog.text

    monkeypatch.setenv("TOKIWA_STRICT_CONFIG", "1")
    with pytest.raises(ConfigError) as exc:
        service._warn_gate_values(settings)
    assert "TOKIWA_STRICT_CONFIG" in str(exc.value) and "nope-not-hex" not in str(exc.value)

    _enable(settings)  # a usable key: strict mode starts normally
    service._warn_gate_values(settings)


def test_strict_config_ignores_the_key_while_deception_is_off(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable(settings, key="nope-not-hex")
    settings.deception.enabled = False
    monkeypatch.setenv("TOKIWA_STRICT_CONFIG", "1")
    # _deception_startup returns before the key check when deception is off; the check itself agrees
    from tokiwa.selfmon.checks import deception_key_error

    assert deception_key_error(settings.deception) is None
