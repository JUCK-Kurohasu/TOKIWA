"""#228: API keys in settings_kv["llm.config"] are encrypted with a key derived from secret.key.

Covers: the cipher itself, what the database row holds, the migration of a plaintext row, and a changed secret.key
(the key is *unreadable*: no crash, no silent switch to mock, an explicit error in the API / calls, ciphertext kept).
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from pydantic import BaseModel, SecretStr

from tokiwa.auth import security
from tokiwa.config import Settings, anthropic_api_key, get_settings, reset_settings_cache
from tokiwa.llm import gateway as gw
from tokiwa.llm import key_crypto
from tokiwa.llm import settings as llm_settings
from tokiwa.llm.base import LLMPurpose, LLMTier, StructuredRequest
from tokiwa.llm.key_crypto import KeyUnreadableError, decrypt_secret, encrypt_secret, is_encrypted
from tokiwa.llm.settings import KEY_BINDINGS, LLM_CONFIG_KEY, LLMConfigUpdate, apply_overlay
from tokiwa.settings_store import get_setting, set_setting

KEY = "sk-ant-api03-ENCRYPTME-0123456789-abcdefghij"
OTHER_KEY = "sk-ant-api03-SECONDKEY-0123456789-abcdefghij"


class _Out(BaseModel):
    ok: bool = True


def _req() -> StructuredRequest:
    return StructuredRequest(
        purpose=LLMPurpose.TEST, tier=LLMTier.FAST, system="s", user="u", prompt_version="test@1"
    )


def _regenerate_secret_key(settings: Settings) -> None:
    """secret.key is gone (restore without it / deleted): the next secret_key() call creates a different one."""
    (Path(settings.server.data_dir) / "secret.key").unlink()
    security.reset_secret_cache()


def _write_secret_key(settings: Settings, text: str) -> None:
    data_dir = Path(settings.server.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "secret.key").write_text(text)
    security.reset_secret_cache()


@pytest.fixture(autouse=True)
def _fresh_unreadable_state() -> None:
    key_crypto.set_unreadable(frozenset())


# --------------------------------------------------------------------------- the cipher


def test_roundtrip_and_format(settings: Settings) -> None:
    token = encrypt_secret("anthropic_api_key", KEY)
    assert token.startswith("enc:v1:") and is_encrypted(token)
    assert KEY not in token
    assert decrypt_secret("anthropic_api_key", token) == KEY
    # random nonce: the same plaintext never produces the same ciphertext
    assert encrypt_secret("anthropic_api_key", KEY) != token


def test_ciphertext_is_bound_to_its_field_and_integrity_protected(settings: Settings) -> None:
    token = encrypt_secret("anthropic_api_key", KEY)
    with pytest.raises(KeyUnreadableError):
        decrypt_secret("openai_api_key", token)  # moved into the other field
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(KeyUnreadableError):
        decrypt_secret("anthropic_api_key", tampered)
    with pytest.raises(KeyUnreadableError):
        decrypt_secret("anthropic_api_key", "enc:v1:!!!not-base64!!!")


def test_legacy_plaintext_passes_through(settings: Settings) -> None:
    assert not is_encrypted(KEY)
    assert decrypt_secret("anthropic_api_key", KEY) == KEY


def test_other_secret_cannot_decrypt(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    token = encrypt_secret("anthropic_api_key", KEY)
    monkeypatch.setenv("TOKIWA_SERVER__SECRET_KEY", "x" * 48)
    reset_settings_cache()
    security.reset_secret_cache()
    with pytest.raises(KeyUnreadableError) as exc:
        decrypt_secret("anthropic_api_key", token)
    assert KEY not in str(exc.value)


# --------------------------------------------------------------------------- what is stored


@pytest.mark.usefixtures("db")
async def test_update_stores_ciphertext_and_the_gateway_gets_plaintext(settings: Settings) -> None:
    gateway, changes = await llm_settings.update_config(
        LLMConfigUpdate(anthropic_api_key=SecretStr(KEY), openai_api_key=SecretStr(OTHER_KEY))
    )
    stored = await get_setting(LLM_CONFIG_KEY)
    assert is_encrypted(stored["anthropic_api_key"]) and is_encrypted(stored["openai_api_key"])
    assert KEY not in json.dumps(stored) and OTHER_KEY not in json.dumps(stored)
    assert KEY not in repr(changes)
    key = gateway.llm.anthropic_api_key
    assert key is not None and key.get_secret_value() == KEY
    view = await llm_settings.config_view(gateway)
    assert view.anthropic_api_key_set and view.openai_api_key_set and view.api_key_unreadable == []
    assert KEY not in view.model_dump_json()


@pytest.mark.usefixtures("db")
async def test_changing_another_field_keeps_the_key_encrypted_and_usable(settings: Settings) -> None:
    await llm_settings.update_config(LLMConfigUpdate(anthropic_api_key=SecretStr(KEY)))
    gateway, _ = await llm_settings.update_config(LLMConfigUpdate(daily_budget_usd=7.0))
    stored = await get_setting(LLM_CONFIG_KEY)
    assert is_encrypted(stored["anthropic_api_key"])
    assert gateway.llm.anthropic_api_key is not None
    assert gateway.llm.anthropic_api_key.get_secret_value() == KEY


@pytest.mark.usefixtures("db")
async def test_legacy_plaintext_row_is_readable_and_migrated(settings: Settings) -> None:
    await set_setting(
        LLM_CONFIG_KEY,
        {"provider": "anthropic", "anthropic_api_key": KEY, KEY_BINDINGS: {"anthropic_api_key": ""}},
    )
    # reading never writes (``tokiwa config show --db`` is read-only)
    assert (await llm_settings.load_overlay())["anthropic_api_key"] == KEY
    assert (await get_setting(LLM_CONFIG_KEY))["anthropic_api_key"] == KEY
    eff = await llm_settings.effective_settings()
    assert eff.llm.anthropic_api_key is not None and eff.llm.anthropic_api_key.get_secret_value() == KEY

    await llm_settings.apply_stored_config()  # startup
    stored = await get_setting(LLM_CONFIG_KEY)
    assert is_encrypted(stored["anthropic_api_key"])
    assert KEY not in json.dumps(stored)
    assert stored[KEY_BINDINGS] == {"anthropic_api_key": ""}  # binding survives
    gateway = gw.get_gateway()
    assert gateway.provider.name == "anthropic" and gateway.provider.available()
    assert gateway.llm.anthropic_api_key is not None
    assert gateway.llm.anthropic_api_key.get_secret_value() == KEY


@pytest.mark.usefixtures("db")
async def test_legacy_row_is_migrated_by_the_next_update_too(settings: Settings) -> None:
    await set_setting(
        LLM_CONFIG_KEY,
        {
            "openai_api_key": OTHER_KEY,
            "openai_base_url": "https://llm.example/v1",
            KEY_BINDINGS: {"openai_api_key": "https://llm.example/v1"},
        },
    )
    await llm_settings.update_config(LLMConfigUpdate(daily_budget_usd=2.0))
    stored = await get_setting(LLM_CONFIG_KEY)
    assert is_encrypted(stored["openai_api_key"])


# --------------------------------------------------------------------------- the secret key changed


@pytest.mark.usefixtures("db")
async def test_changed_secret_key_is_explicit_not_mock_and_keeps_the_ciphertext(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    await llm_settings.update_config(
        LLMConfigUpdate(provider="auto", anthropic_api_key=SecretStr(KEY), daily_budget_usd=5.0)
    )
    cipher = (await get_setting(LLM_CONFIG_KEY))["anthropic_api_key"]
    assert gw.get_gateway().provider.name == "anthropic"

    _regenerate_secret_key(settings)
    gw.set_gateway(None)
    with caplog.at_level("WARNING"):
        await llm_settings.apply_stored_config()  # restart with a different secret.key
    assert "cannot be read" in caplog.text and KEY not in caplog.text

    gateway = gw.get_gateway()
    # no crash and NOT the mock provider: auto would otherwise resolve to mock with no key
    assert gateway.provider.name == "anthropic"
    assert not gateway.provider.available()
    assert gateway.llm.daily_budget_usd == 5.0  # the other overrides still apply
    assert key_crypto.unreadable_fields() == {"anthropic_api_key"}

    view = await llm_settings.config_view(gateway)
    assert view.api_key_unreadable == ["anthropic"]
    assert view.anthropic_api_key_set is False and view.available is False
    assert "anthropic_api_key" not in view.overridden

    res = await gateway.structured(_req(), _Out)
    assert res.status == "error" and res.error is not None
    assert "cannot be read" in res.error and "Enter the API key again" in res.error
    assert KEY not in res.error

    # another setting can still be changed; the unreadable ciphertext stays in the row untouched
    await llm_settings.update_config(LLMConfigUpdate(daily_budget_usd=6.0))
    assert (await get_setting(LLM_CONFIG_KEY))["anthropic_api_key"] == cipher
    assert key_crypto.unreadable_fields() == {"anthropic_api_key"}

    # entering the key again fixes it
    gateway, _ = await llm_settings.update_config(LLMConfigUpdate(anthropic_api_key=SecretStr(OTHER_KEY)))
    assert key_crypto.unreadable_fields() == frozenset()
    assert gateway.provider.available()
    assert (await llm_settings.config_view(gateway)).api_key_unreadable == []
    assert (await get_setting(LLM_CONFIG_KEY))["anthropic_api_key"] != cipher


@pytest.mark.usefixtures("db")
async def test_unreadable_key_ciphertext_opens_again_when_the_old_secret_returns(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    await llm_settings.update_config(LLMConfigUpdate(anthropic_api_key=SecretStr(KEY)))
    original = (Path(settings.server.data_dir) / "secret.key").read_text()
    _regenerate_secret_key(settings)
    state = await llm_settings.read_overlay()
    assert state.unreadable == {"anthropic_api_key"} and "anthropic_api_key" not in state.overlay
    (Path(settings.server.data_dir) / "secret.key").write_text(original)
    security.reset_secret_cache()
    state = await llm_settings.read_overlay()
    assert state.unreadable == frozenset() and state.overlay["anthropic_api_key"] == KEY


@pytest.mark.usefixtures("db")
async def test_unreadable_key_is_not_replaced_by_the_environment_key(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stored override is broken: the env key must not quietly stand in for it (a different account is billed)."""
    await llm_settings.update_config(LLMConfigUpdate(provider="anthropic", anthropic_api_key=SecretStr(KEY)))
    _regenerate_secret_key(settings)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-env-0000000000000000000000")
    reset_settings_cache()
    state = await llm_settings.read_overlay()
    eff = apply_overlay(get_settings(), state.overlay, unreadable=state.unreadable)
    assert eff.llm.provider == "anthropic"
    assert anthropic_api_key(eff) is None  # blanked: neither the env key nor anything else is used instead


@pytest.mark.usefixtures("db")
async def test_unreadable_openai_key_does_not_send_an_unauthenticated_request(
    settings: Settings,
) -> None:
    await llm_settings.update_config(
        LLMConfigUpdate(
            provider="openai_compat",
            openai_base_url="https://llm.example/v1",
            openai_api_key=SecretStr(OTHER_KEY),
        )
    )
    _regenerate_secret_key(settings)
    gw.set_gateway(None)
    gateway = await llm_settings.rebuild_gateway()
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={})

    gateway.provider._transport = httpx.MockTransport(handler)  # type: ignore[attr-defined]
    res = await gateway.structured(_req(), _Out)
    assert res.status == "error" and "cannot be read" in (res.error or "")
    assert calls == []  # nothing left the host
    assert (await llm_settings.config_view(gateway)).api_key_unreadable == ["openai_compat"]


@pytest.mark.usefixtures("db")
async def test_reset_clears_an_unreadable_key_too(settings: Settings) -> None:
    await llm_settings.update_config(LLMConfigUpdate(anthropic_api_key=SecretStr(KEY)))
    _regenerate_secret_key(settings)
    gateway, cleared = await llm_settings.reset_overrides()
    assert "anthropic_api_key" in cleared
    assert await get_setting(LLM_CONFIG_KEY) == {}
    assert key_crypto.unreadable_fields() == frozenset()
    assert (await llm_settings.config_view(gateway)).api_key_unreadable == []


@pytest.mark.usefixtures("db")
async def test_ui_override_disabled_ignores_unreadable_state(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    await llm_settings.update_config(LLMConfigUpdate(anthropic_api_key=SecretStr(KEY)))
    _regenerate_secret_key(settings)
    monkeypatch.setenv("TOKIWA_LLM__ALLOW_UI_OVERRIDE", "false")
    reset_settings_cache()
    gateway = await llm_settings.rebuild_gateway()
    assert key_crypto.unreadable_fields() == frozenset()
    assert (await llm_settings.config_view(gateway)).api_key_unreadable == []
    assert gateway.provider.name == "mock"


# --------------------------------------------------------------------------- the route


@pytest.mark.usefixtures("db")
async def test_route_reports_unreadable_key(
    client: httpx.AsyncClient, admin_headers: dict[str, str], settings: Settings
) -> None:
    r = await client.put(
        "/api/v1/llm/config",
        json={"provider": "auto", "anthropic_api_key": KEY},
        headers=admin_headers,
    )
    assert r.status_code == 200, r.text
    assert KEY not in r.text and r.json()["api_key_unreadable"] == []
    # A regenerated secret.key would also invalidate the admin's JWT, so make the stored value unopenable instead
    # (what the database holds after such a change: a ciphertext made under a different key).
    row = await get_setting(LLM_CONFIG_KEY)
    row["anthropic_api_key"] = "enc:v1:" + "A" * 60
    await set_setting(LLM_CONFIG_KEY, row)
    await llm_settings.rebuild_gateway()
    r = await client.get("/api/v1/llm/config", headers=admin_headers)
    assert r.status_code == 200 and r.json()["api_key_unreadable"] == ["anthropic"]
    assert r.json()["available"] is False
    t = await client.post("/api/v1/llm/test", headers=admin_headers)
    assert t.status_code == 200
    assert t.json()["ok"] is False and "cannot be read" in (t.json()["error"] or "")


@pytest.mark.usefixtures("db")
async def test_saving_a_key_without_a_usable_secret_key_is_refused_and_stores_nothing(
    settings: Settings,
) -> None:
    _write_secret_key(settings, "")  # empty: secret_key() refuses it
    with pytest.raises(KeyUnreadableError):
        await llm_settings.update_config(LLMConfigUpdate(anthropic_api_key=SecretStr(KEY)))
    assert await get_setting(LLM_CONFIG_KEY) == {}
