"""Runtime LLM configuration (UI-editable overlay). OWNER: llm module.

Static configuration comes from env / ``tokiwa.yaml`` (:class:`tokiwa.config.LLMSettings`). Operators can override a
subset of it from the UI; those overrides are stored as a JSON object in ``settings_kv["llm.config"]`` and overlaid
on the static settings to build the process-wide :class:`~tokiwa.llm.gateway.LLMGateway`.

- Only keys in :data:`EDITABLE_FIELDS` / :data:`SECRET_FIELDS` are honoured; unknown or invalid stored values are
  ignored (logged) so a bad row can never brick startup.
- ``null`` in an update means "remove the override" (revert to the static value).
- API keys are write-only: they may be stored in the overlay but are never returned by :func:`config_view` or written
  to the audit log. **They are encrypted in the database (#228)**: ``enc:v2:...`` (AES-GCM, key from
  ``data_dir/llm.key``; :mod:`tokiwa.llm.key_crypto`). A row stored in plaintext by an older version, an ``enc:v1``
  value (key derived from ``secret.key``, before 2026-12-09) and a value under a retired ring key are read as is and
  rewritten under the active key at startup / on the next change. When the key changed the ciphertext cannot be opened:
  the key is treated as *not usable* (never as "no key, so mock"): the provider is pinned, calls fail with a message
  that says to enter the key again, ``GET /llm/config`` lists the provider in ``api_key_unreadable`` and the UI shows
  it; the ciphertext stays in the row (it opens again if the old ``llm.key`` is restored).
- Other modules that need runtime LLM values (e.g. ``output_language``) should read ``get_gateway().llm``
  (or :func:`effective_llm_settings`), not ``get_settings().llm``.
- **API keys are bound to their endpoint (#98).** A runtime ``*_base_url`` must pass
  :func:`tokiwa.llm.endpoints.validate_runtime_base_url` (https, http only for loopback, no link-local / metadata,
  no private address unless ``llm.runtime_allow_private_endpoints``).
  Changing it drops the stored key for that provider unless a new key comes in the same update, and while a runtime
  URL is set only a key entered *for that URL* is used - the static / ``ANTHROPIC_API_KEY`` key is blanked, so a
  hijacked admin session cannot make TOKIWA send an existing key to a host of its choosing. The binding is kept in
  the overlay under ``_key_bound_to`` (key field -> URL it was entered for, ``""`` = the static endpoint). Rows from
  before this rule (a runtime URL + key without a binding) are treated fail-closed: the key is ignored until re-entered.
- **Precedence (#172).** Overrides saved from the UI win over env / YAML for the fields they set. With
  ``llm.allow_ui_override: false`` (env / YAML only) they are ignored entirely and ``PUT /llm/config`` is refused, so a
  pinned ``TOKIWA_LLM__PROVIDER=mock`` cannot be undone from the UI or by restoring an old database. Startup logs a
  WARNING listing every stored field that differs from the static value; :func:`reset_overrides` (``DELETE
  /llm/config``) removes all of them.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

from tokiwa.config import LLMSettings, Settings, anthropic_api_key, get_settings
from tokiwa.llm import key_crypto
from tokiwa.llm.endpoints import check_resolved, validate_runtime_base_url
from tokiwa.llm.gateway import LLMGateway, get_gateway, set_gateway
from tokiwa.runtime import on_startup
from tokiwa.settings_store import get_setting, set_setting

log = logging.getLogger(__name__)

LLM_CONFIG_KEY = "llm.config"

EDITABLE_FIELDS: frozenset[str] = frozenset(
    {
        "provider",
        "model_fast",
        "model_deep",
        "effort_fast",
        "effort_deep",
        "max_output_tokens",
        "max_input_tokens_per_call",
        "daily_budget_usd",
        "enable_fallbacks",
        "prompt_cache",
        "output_language",
        "request_timeout_seconds",
        "anthropic_base_url",
        "openai_base_url",
    }
)
SECRET_FIELDS: frozenset[str] = frozenset({"anthropic_api_key", "openai_api_key"})

_URL_FIELDS: frozenset[str] = frozenset({"anthropic_base_url", "openai_base_url"})
# Which endpoint each stored key belongs to (#98).
KEY_URL_FIELDS: dict[str, str] = {
    "anthropic_api_key": "anthropic_base_url",
    "openai_api_key": "openai_base_url",
}
KEY_BINDINGS = "_key_bound_to"  # internal overlay entry, never an LLMSettings field
_PROVIDER_OF_KEY = {"anthropic_api_key": "anthropic", "openai_api_key": "openai_compat"}

Effort = Literal["low", "medium", "high", "xhigh", "max"]


def mask_url(url: str | None) -> str | None:
    """Hide ``user:password@`` in a URL before showing or auditing it."""
    if not url:
        return url
    parts = urlsplit(url)
    if "@" not in parts.netloc:
        return url
    host = parts.netloc.rsplit("@", 1)[1]
    return urlunsplit((parts.scheme, f"[REDACTED]@{host}", parts.path, parts.query, parts.fragment))


class LLMConfigUpdate(BaseModel):
    """``PUT /llm/config`` body. Omitted fields are unchanged; ``null`` reverts a field to its static value."""

    model_config = ConfigDict(extra="forbid")

    provider: Literal["auto", "anthropic", "openai_compat", "mock"] | None = None
    model_fast: str | None = Field(default=None, min_length=1, max_length=64)
    model_deep: str | None = Field(default=None, min_length=1, max_length=64)
    effort_fast: Effort | None = None
    effort_deep: Effort | None = None
    max_output_tokens: int | None = Field(default=None, ge=256, le=128_000)
    max_input_tokens_per_call: int | None = Field(default=None, ge=1_000, le=1_000_000)
    daily_budget_usd: float | None = Field(default=None, ge=0, le=100_000)
    enable_fallbacks: bool | None = None
    prompt_cache: bool | None = None
    output_language: Literal["ja", "en"] | None = None
    request_timeout_seconds: float | None = Field(default=None, gt=0, le=3_600)
    anthropic_base_url: str | None = Field(default=None, max_length=512)
    openai_base_url: str | None = Field(default=None, max_length=512)
    # Write-only secrets. "" or null clears the override.
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None

    @field_validator("anthropic_base_url", "openai_base_url")
    @classmethod
    def _endpoint_url(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        return validate_runtime_base_url(v)


class UIOverrideLockedError(RuntimeError):
    """``llm.allow_ui_override`` is false: LLM settings are pinned by env / YAML."""


class LLMConfigOut(BaseModel):
    """``GET /llm/config``. Never contains API keys - only whether one is configured."""

    provider: str  # configured setting: auto | anthropic | openai_compat | mock
    active_provider: str  # provider actually in use (auto resolved)
    available: bool
    model_fast: str
    model_deep: str
    effort_fast: str
    effort_deep: str
    daily_budget_usd: float
    spent_today_usd: float
    output_language: str
    enable_fallbacks: bool
    prompt_cache: bool
    max_output_tokens: int
    max_input_tokens_per_call: int
    request_timeout_seconds: float
    anthropic_base_url: str | None = None
    openai_base_url: str | None = None
    anthropic_api_key_set: bool = False
    openai_api_key_set: bool = False
    overridden: list[str] = Field(default_factory=list)  # fields currently set by the runtime overlay
    # False when llm.allow_ui_override is false: the UI cannot change LLM settings and stored overrides are ignored.
    ui_override_allowed: bool = True
    # Fields stored in the database but not applied because UI overrides are disabled (#172).
    ignored_overrides: list[str] = Field(default_factory=list)
    # Providers whose endpoint was changed at runtime but have no key entered for that endpoint (#98): the key must be
    # entered again (static / env keys are never sent to a runtime-set endpoint).
    api_key_rebind_required: list[str] = Field(default_factory=list)
    # Providers whose stored API key cannot be decrypted with the current llm.key (#228): enter the key again (or
    # restore the original llm.key). Calls of that provider fail with an explicit error until then; they do not
    # fall back to mock.
    api_key_unreadable: list[str] = Field(default_factory=list)
    # Configured models without a price: their calls are charged at the highest known rates (#35). Fix: llm.pricing.
    unpriced_models: list[str] = Field(default_factory=list)


def _validate_with(base: LLMSettings, extra: dict[str, Any]) -> LLMSettings:
    data = base.model_dump()
    # model_dump keeps SecretStr objects; LLMSettings accepts them back.
    data.update(extra)
    return LLMSettings.model_validate(data)


def clean_overlay(base: LLMSettings, overlay: dict[str, Any]) -> dict[str, Any]:
    """Drop unknown keys and values that do not validate (logged); keys not bound to their endpoint are dropped.

    URLs are re-checked with the runtime rules, so a row stored before #98 (``http://attacker``, ``169.254...``) or
    written to the DB directly is ignored instead of applied.
    """
    allowed = EDITABLE_FIELDS | SECRET_FIELDS
    clean: dict[str, Any] = {}
    for key, value in overlay.items():
        if key == KEY_BINDINGS:
            continue
        if key not in allowed:
            log.warning("ignoring unknown llm.config key %r", key)
            continue
        if value is None or (key in SECRET_FIELDS and value == ""):
            continue
        try:
            if key in _URL_FIELDS:
                # allow_private=True: a URL saved before the private-address rule is kept (and refused per call,
                # with a reason the LLM page shows) rather than silently replaced by the static endpoint.
                value = validate_runtime_base_url(str(value), allow_private=True)
            _validate_with(base, {key: value})
        except (ValidationError, ValueError) as exc:
            reason = str(exc).splitlines()[0] if key in _URL_FIELDS else "invalid value"
            log.warning("ignoring stored llm.config value for %r (%s)", key, reason)
            continue
        clean[key] = value
    bindings = overlay.get(KEY_BINDINGS)
    bindings = bindings if isinstance(bindings, dict) else {}
    for key_field, url_field in KEY_URL_FIELDS.items():
        if key_field not in clean:
            continue
        url = clean.get(url_field)
        bound = bindings.get(key_field)
        # Runtime URL: the key must have been entered for exactly that URL. Static URL: a key entered for the static
        # endpoint ("") or a pre-#98 row without any binding (None) - never a key entered for some other runtime URL.
        if (bound != url) if url is not None else (bound not in (None, "")):
            log.warning(
                "ignoring stored %s: it was not entered for the configured endpoint; enter the key again",
                key_field,
            )
            clean.pop(key_field)
    return clean


def _effective_overlay(clean: dict[str, Any]) -> dict[str, Any]:
    """``clean`` plus blank keys for providers whose endpoint is set at runtime without a key bound to it.

    The blank ("" -> no key) also disables the static key and the ``ANTHROPIC_API_KEY`` fallback for that provider.
    """
    out = dict(clean)
    for key_field, url_field in KEY_URL_FIELDS.items():
        if url_field in clean and key_field not in clean:
            out[key_field] = SecretStr("")
    return out


def rebind_required(clean: dict[str, Any]) -> list[str]:
    """Providers whose runtime endpoint has no key entered for it."""
    return [
        _PROVIDER_OF_KEY[k]
        for k, url_field in KEY_URL_FIELDS.items()
        if url_field in clean and k not in clean
    ]


def apply_overlay(
    base: Settings, overlay: dict[str, Any], *, unreadable: frozenset[str] = frozenset()
) -> Settings:
    """Static settings + runtime overlay -> effective settings (pure function).

    With ``llm.allow_ui_override`` false the overlay is ignored (#172). ``unreadable``: key fields whose stored value
    could not be decrypted (#228) - the key is blanked (so neither the static key nor ``ANTHROPIC_API_KEY`` is used in
    its place) and, with ``provider: auto``, the provider is pinned to the one that owns the key, so the failure is
    visible instead of ``auto`` quietly resolving to mock.
    """
    if not base.llm.allow_ui_override:
        return base
    clean = clean_overlay(base.llm, overlay)
    if not clean and not unreadable:
        return base
    effective = _effective_overlay(clean)
    for key_field in sorted(unreadable & SECRET_FIELDS):
        if key_field not in clean:
            effective[key_field] = SecretStr("")
    llm = _validate_with(base.llm, effective)
    eff = base.model_copy(update={"llm": llm})
    if llm.provider == "auto" and unreadable:
        resolves_to = (
            "anthropic" if anthropic_api_key(eff) else ("openai_compat" if llm.openai_base_url else "mock")
        )
        pinned = next((p for k, p in _PROVIDER_OF_KEY.items() if k in unreadable), None)
        if resolves_to == "mock" and pinned is not None:
            eff = base.model_copy(update={"llm": llm.model_copy(update={"provider": pinned})})
    return eff


def overridden_differences(base: LLMSettings, overlay: dict[str, Any]) -> list[str]:
    """Names of stored override fields whose value differs from the static (env / YAML / default) value.

    Secrets are compared by value but only ever reported by name.
    """
    clean = clean_overlay(base, overlay)
    differ: list[str] = []
    for key, value in sorted(clean.items()):
        static = getattr(base, key, None)
        if isinstance(static, SecretStr):
            static = static.get_secret_value()
        if static != value:
            differ.append(key)
    return differ


@dataclass
class StoredOverlay:
    """The ``llm.config`` row with its API keys decrypted (#228).

    ``overlay``: plaintext view used everywhere else. ``unreadable``: key fields whose ciphertext does not open with the
    current keys - absent from ``overlay``, ciphertext kept in ``kept_ciphertext`` so a change of another field
    does not destroy it. ``legacy_plaintext``: key fields found unencrypted (to be rewritten encrypted). ``stale``:
    key fields encrypted under a key other than the active ``llm.key`` one (``enc:v1`` from ``secret.key``, or a
    retired ring key) - readable, to be rewritten under the active key.
    """

    overlay: dict[str, Any] = field(default_factory=dict)
    unreadable: frozenset[str] = frozenset()
    kept_ciphertext: dict[str, str] = field(default_factory=dict)
    legacy_plaintext: frozenset[str] = frozenset()
    stale: frozenset[str] = frozenset()


async def read_overlay() -> StoredOverlay:
    """Read the row and decrypt its keys. Read-only (the migration of legacy rows is :func:`persist_overlay`)."""
    raw = await get_setting(LLM_CONFIG_KEY, {})
    out = StoredOverlay(overlay=dict(raw))
    unreadable: set[str] = set()
    legacy: set[str] = set()
    stale: set[str] = set()
    for key_field in SECRET_FIELDS:
        value = raw.get(key_field)
        if not isinstance(value, str) or not value:
            continue
        if not key_crypto.is_encrypted(value):
            legacy.add(key_field)
            continue
        try:
            out.overlay[key_field], is_stale = key_crypto.open_secret(key_field, value)
        except key_crypto.KeyUnreadableError:
            out.overlay.pop(key_field, None)
            out.kept_ciphertext[key_field] = value
            unreadable.add(key_field)
            continue
        if is_stale:
            stale.add(key_field)
    out.unreadable = frozenset(unreadable)
    out.legacy_plaintext = frozenset(legacy)
    out.stale = frozenset(stale)
    return out


async def persist_overlay(overlay: dict[str, Any], kept_ciphertext: dict[str, str] | None = None) -> None:
    """Store ``overlay`` with its API keys encrypted; ``kept_ciphertext`` (unreadable keys) is written back as is.

    Raises :class:`~tokiwa.llm.key_crypto.KeyUnreadableError` when no usable secret key exists (nothing is written).
    """
    stored = dict(overlay)
    for key_field in SECRET_FIELDS:
        value = stored.get(key_field)
        if isinstance(value, str) and value:
            stored[key_field] = key_crypto.encrypt_secret(key_field, value)
    for key_field, cipher in (kept_ciphertext or {}).items():
        stored.setdefault(key_field, cipher)
    await set_setting(LLM_CONFIG_KEY, stored)


async def load_overlay() -> dict[str, Any]:
    """The overlay with keys in plaintext (unreadable keys are left out). Never writes."""
    return (await read_overlay()).overlay


async def _migrate_legacy(state: StoredOverlay) -> None:
    """Rewrite plaintext keys (before #228) and keys under an older key (``enc:v1`` from ``secret.key``, a retired
    ``llm.key`` line) under the active ``llm.key`` key. Unreadable values are kept as they are."""
    rewrite = state.legacy_plaintext | state.stale
    if not rewrite:
        return
    try:
        await persist_overlay(state.overlay, state.kept_ciphertext)
    except key_crypto.KeyUnreadableError:
        log.warning(
            "could not encrypt the stored LLM API key(s) now (no usable llm.key or secret.key); will retry"
        )
    except Exception:
        log.exception("could not rewrite the stored LLM API key(s) in encrypted form")
    else:
        log.info(
            "stored LLM API key(s) %s were rewritten under the active key of %s",
            ", ".join(sorted(rewrite)),
            key_crypto.KEY_FILE_NAME,
        )


async def effective_settings() -> Settings:
    state = await read_overlay()
    return apply_overlay(get_settings(), state.overlay, unreadable=state.unreadable)


def effective_llm_settings() -> LLMSettings:
    """Runtime LLM settings as used by the current gateway (sync; no DB access)."""
    return get_gateway().llm


def _runtime_endpoints(settings: Settings) -> dict[str, str]:
    """``*_base_url`` values that came from the UI overlay (differ from the static ones): the ones to resolve and check."""
    static = get_settings().llm
    if not static.allow_ui_override:
        return {}
    out: dict[str, str] = {}
    for url_field in sorted(_URL_FIELDS):
        value = getattr(settings.llm, url_field)
        if value and value != getattr(static, url_field):
            out[url_field] = str(value)
    return out


async def rebuild_gateway() -> LLMGateway:
    state = await read_overlay()
    await _migrate_legacy(state)
    base = get_settings()
    settings = apply_overlay(base, state.overlay, unreadable=state.unreadable)
    unreadable = state.unreadable if base.llm.allow_ui_override else frozenset()
    key_crypto.set_unreadable(unreadable)
    if unreadable:
        # Names only. Loud on purpose: LLM calls of that provider fail until the key is entered again.
        log.warning("%s", key_crypto.unreadable_message(unreadable))
    gateway = LLMGateway(settings=settings, runtime_endpoints=_runtime_endpoints(settings))
    set_gateway(gateway)
    log.info("LLM gateway rebuilt (provider=%s)", gateway.provider.name)
    return gateway


async def update_config(update: LLMConfigUpdate) -> tuple[LLMGateway, dict[str, str]]:
    """Merge ``update`` into the stored overlay, persist it and rebuild the gateway.

    Returns the new gateway and an audit-safe summary of the change (secrets reported as "set"/"cleared").
    Raises :class:`UIOverrideLockedError` when ``llm.allow_ui_override`` is false, ``ValueError``
    (:class:`~tokiwa.llm.endpoints.EndpointResolutionError`) when a new base URL's host name resolves to an internal /
    link-local / metadata address (#228; the lookup runs off the event loop), and
    :class:`~tokiwa.llm.key_crypto.KeyUnreadableError` when neither llm.key nor secret.key can encrypt a key.
    """
    if not get_settings().llm.allow_ui_override:
        raise UIOverrideLockedError(
            "LLM settings are pinned by the environment / tokiwa.yaml (llm.allow_ui_override=false)"
        )
    for url_field in sorted(_URL_FIELDS & update.model_fields_set):
        new_url = getattr(update, url_field)
        if new_url:
            await check_resolved(new_url)
    state = await read_overlay()
    overlay = state.overlay
    kept = dict(state.kept_ciphertext)  # unreadable keys stay in the row unless replaced / cleared below
    before = dict(overlay)
    raw_bindings = overlay.pop(KEY_BINDINGS, None)
    bindings: dict[str, str] = dict(raw_bindings) if isinstance(raw_bindings, dict) else {}
    changes: dict[str, str] = {}
    keys_set: set[str] = set()
    for key in update.model_fields_set:
        value = getattr(update, key)
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if value is None or (key in SECRET_FIELDS and value == ""):
            if key in overlay or key in kept:
                overlay.pop(key, None)
                kept.pop(key, None)
                changes[key] = "cleared" if key in SECRET_FIELDS else "reverted"
            if key in SECRET_FIELDS:
                bindings.pop(key, None)
            continue
        overlay[key] = value
        if key in SECRET_FIELDS:
            kept.pop(key, None)
            keys_set.add(key)
            changes[key] = "set"
        elif key in _URL_FIELDS:
            changes[key] = mask_url(str(value)) or ""
        else:
            changes[key] = repr(value)
    # Bind keys to endpoints (#98): a changed endpoint invalidates the stored key unless a new one came with it.
    for key_field, url_field in KEY_URL_FIELDS.items():
        if key_field in keys_set:
            bindings[key_field] = overlay.get(url_field) or ""
        elif before.get(url_field) != overlay.get(url_field):
            if key_field in overlay or key_field in kept:
                overlay.pop(key_field, None)
                kept.pop(key_field, None)
                changes[key_field] = "cleared (endpoint changed; enter the key again)"
            bindings.pop(key_field, None)
    if bindings:
        overlay[KEY_BINDINGS] = bindings
    # Input was validated by LLMConfigUpdate; clean_overlay additionally guards against stale/corrupt rows.
    await persist_overlay(overlay, kept)
    return await rebuild_gateway(), changes


async def reset_overrides() -> tuple[LLMGateway, list[str]]:
    """Remove every UI override (and key binding) and rebuild the gateway from env / YAML. Returns the field names.

    Allowed even when ``llm.allow_ui_override`` is false (clearing stored rows only ever moves towards the static
    configuration).
    """
    state = await read_overlay()
    cleared = sorted({*state.overlay, *state.unreadable} - {KEY_BINDINGS})
    await set_setting(LLM_CONFIG_KEY, {})
    return await rebuild_gateway(), cleared


async def config_view(gateway: LLMGateway | None = None) -> LLMConfigOut:
    gw = gateway or get_gateway()
    llm = gw.llm
    static = get_settings().llm
    state = await read_overlay()
    stored = clean_overlay(static, state.overlay)
    overlay = stored if static.allow_ui_override else {}
    unreadable = state.unreadable if static.allow_ui_override else frozenset()
    try:
        spent = await gw.spent_today_usd()
    except Exception:
        log.exception("failed to compute LLM spend")
        spent = 0.0
    openai_key = llm.openai_api_key
    return LLMConfigOut(
        provider=llm.provider,
        active_provider=gw.provider.name,
        available=gw.provider.available(),
        model_fast=llm.model_fast,
        model_deep=llm.model_deep,
        effort_fast=llm.effort_fast,
        effort_deep=llm.effort_deep,
        daily_budget_usd=llm.daily_budget_usd,
        spent_today_usd=round(spent, 6),
        output_language=llm.output_language,
        enable_fallbacks=llm.enable_fallbacks,
        prompt_cache=llm.prompt_cache,
        max_output_tokens=llm.max_output_tokens,
        max_input_tokens_per_call=llm.max_input_tokens_per_call,
        request_timeout_seconds=llm.request_timeout_seconds,
        anthropic_base_url=mask_url(llm.anthropic_base_url),
        openai_base_url=mask_url(llm.openai_base_url),
        anthropic_api_key_set=anthropic_api_key(gw.settings) is not None,
        openai_api_key_set=bool(openai_key is not None and openai_key.get_secret_value()),
        overridden=sorted(overlay),
        ui_override_allowed=static.allow_ui_override,
        ignored_overrides=[] if static.allow_ui_override else sorted(stored),
        api_key_rebind_required=rebind_required(overlay),
        api_key_unreadable=sorted(_PROVIDER_OF_KEY[k] for k in unreadable if k in _PROVIDER_OF_KEY),
        unpriced_models=gw.unpriced_models(),
    )


@on_startup
async def apply_stored_config() -> None:
    """Apply the stored overlay at startup.

    Only rebuilds when an overlay exists, so a gateway installed explicitly (tests, embedding) is left alone
    otherwise - ``get_gateway()`` already builds one from static settings lazily.
    """
    try:
        state = await read_overlay()
    except Exception:
        log.exception("could not read %s; using static LLM settings", LLM_CONFIG_KEY)
        return
    overlay = state.overlay
    if not overlay and not state.unreadable:
        return
    static = get_settings().llm
    if not static.allow_ui_override:
        stored = sorted(clean_overlay(static, overlay))
        if stored:
            log.warning(
                "llm.allow_ui_override=false: ignoring LLM settings saved from the UI for: %s "
                "(clear them with DELETE /api/v1/llm/config or the reset button on the LLM settings page)",
                ", ".join(stored),
            )
        return
    differ = overridden_differences(static, overlay)
    if differ:
        # Names only: values may be secrets or attacker-chosen URLs (#172).
        log.warning(
            "LLM settings saved from the UI override the environment / tokiwa.yaml for: %s. To pin the static "
            "configuration set llm.allow_ui_override=false; to clear them use DELETE /api/v1/llm/config or the reset "
            "button on the LLM settings page",
            ", ".join(differ),
        )
    await rebuild_gateway()
