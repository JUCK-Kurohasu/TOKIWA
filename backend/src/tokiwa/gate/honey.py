"""Gate side of the derived honeytoken / canary values (audit #233, :mod:`tokiwa.deception.gate_derive`).

When the server runs with ``deception.gate_derive_key`` its policy holds ``{{HONEY:<slot>:<asset id>}}`` placeholders
(decoy paths and bodies, the HTML snippet) and ``honey_derivation.key_fingerprint``. The Gate holds the same key (its own
setting, never read from the policy) and fills the placeholders in when it installs a policy:

* the fingerprints match            -> values are derived and substituted;
* the Gate has no (usable) key      -> the items with placeholders are not served and the server is told;
* the fingerprints differ           -> the same: values derived with another key would never trip a detector, and
                                       serving them would only look like a working trap;
* placeholders without a declaration (or of a version / a slot this Gate does not know) -> not served either.

Whatever the case, a placeholder is never served as text. Content without placeholders is served as before.

``canary_mint`` (ADR-0010 S3) follows the same rules: in this mode it comes without keys, and the Gate derives them.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from tokiwa.config import ConfigError, DeceptionSettings, strict_config_enabled
from tokiwa.deception import minted
from tokiwa.deception.gate_derive import (
    SUPPORTED_VERSIONS,
    GateDeriveError,
    derive_value,
    fingerprint,
    has_placeholder,
    has_unknown_placeholder,
    load_gate_keys,
    substitute,
)
from tokiwa.deception.tokens import Slot
from tokiwa.schemas.honey import CanaryMint, HoneyRef, MintKind
from tokiwa.schemas.response import DecoyRoute, GatePolicy

log = logging.getLogger(__name__)

# honey states (stats / health): off = the policy holds no placeholders
OFF = "off"
OK = "ok"
KEY_MISSING = "key_missing"
KEY_MISMATCH = "key_mismatch"
KEY_INVALID = "key_invalid"
UNSUPPORTED = "unsupported"


@dataclass(frozen=True, slots=True)
class HoneyKey:
    """The Gate's own derivation key (None key = none configured or unusable, ``error`` says which)."""

    key: bytes | None = None
    fingerprint: str | None = None
    error: str | None = None


def honey_key_from(cfg: DeceptionSettings) -> HoneyKey:
    """The key from ``deception.gate_derive_key`` (the active one: retired keys are the server's concern).

    A key that is set but unusable is reported, never silently ignored; ``TOKIWA_STRICT_CONFIG=1`` refuses to start.
    """
    try:
        keys = load_gate_keys(cfg)
    except GateDeriveError as exc:
        log.error("gate: %s; policy content derived from it is not served", exc)
        if strict_config_enabled():
            raise ConfigError(f"{exc} (TOKIWA_STRICT_CONFIG is set)") from None
        return HoneyKey(error=str(exc))
    if keys is None:
        return HoneyKey()
    return HoneyKey(keys.active, keys.fingerprint)


@dataclass(frozen=True, slots=True)
class Materialized:
    """A policy with its placeholders resolved (or the items with placeholders removed), and what happened."""

    policy: GatePolicy
    state: str  # one of the constants above
    problem: str | None = None  # a sentence for the log / the event; never a key or a value
    dropped: int = 0  # decoy routes (plus the HTML snippet) not served because they could not be resolved


def _texts(route: DecoyRoute) -> list[str]:
    """The texts of a route that may hold placeholders."""
    return [route.path, route.body, *([route.challenge.body] if route.challenge is not None else [])]


def _route_has_placeholder(route: DecoyRoute) -> bool:
    return any(has_placeholder(text) for text in _texts(route))


def _resolve_route(route: DecoyRoute, key: bytes) -> DecoyRoute:
    if not _route_has_placeholder(route):
        return route
    update: dict[str, object] = {"path": substitute(route.path, key), "body": substitute(route.body, key)}
    if route.challenge is not None:
        update["challenge"] = route.challenge.model_copy(
            update={"body": substitute(route.challenge.body, key)}
        )
    return route.model_copy(update=update)


def _resolve_ref(ref: HoneyRef, key: bytes) -> HoneyRef:
    """A derived ref (no value in the policy) gets its value from the Gate's key; an unknown slot gets none."""
    if ref.value is not None:
        return ref
    try:
        return ref.model_copy(update={"value": derive_value(key, ref.asset_id, Slot(ref.slot))})
    except ValueError:
        return ref


def _mint_needs_key(mint: CanaryMint | None) -> bool:
    """Does making values per response take the Gate's own key? (Plain mode: the keys are in the policy.)"""
    return mint is not None and (
        any(k.key is None for k in mint.kinds) or any(has_placeholder(text.html) for text in mint.texts)
    )


def _resolve_mint(mint: CanaryMint, key: bytes) -> CanaryMint:
    """The keys the policy leaves out, and other honey values in an operator's own template; a slot this Gate does not know
    keeps no key, so nothing is made for it."""

    def with_key(kind: MintKind) -> MintKind:
        if kind.key is not None:
            return kind
        try:
            derived = minted.derive_key(key, kind.asset_id, Slot(kind.slot))
        except ValueError:
            return kind
        return kind.model_copy(update={"key": derived.hex()})

    texts = [
        t.model_copy(update={"html": substitute(t.html, key)})
        for t in mint.texts
        if not has_unknown_placeholder(t.html)
    ]
    return mint.model_copy(update={"kinds": [with_key(k) for k in mint.kinds], "texts": texts})


def materialize(policy: GatePolicy, honey: HoneyKey) -> Materialized:
    """Resolve the placeholders of ``policy`` with the Gate's key. Pure; the input is not modified."""
    carrying = [r for r in policy.decoys if _route_has_placeholder(r)]
    mint = policy.canary_mint
    mint_needs_key = _mint_needs_key(mint)
    snippet = has_placeholder(policy.html_injection)
    declared = policy.honey_derivation
    if not carrying and not snippet and not mint_needs_key:
        return Materialized(policy, OK if declared is not None and honey.key is not None else OFF)

    problem: str | None = None
    state = OK
    if declared is None or declared.version not in SUPPORTED_VERSIONS:
        state = UNSUPPORTED
        problem = (
            "the policy holds honeytoken placeholders but no derivation this Gate understands "
            f"(honey_derivation: {'missing' if declared is None else f'version {declared.version}'})"
        )
    elif has_unknown_placeholder(policy.html_injection) or any(
        has_unknown_placeholder(text) for r in carrying for text in _texts(r)
    ):
        state = UNSUPPORTED  # a newer server: substituting would leave the mark standing as text
        problem = (
            "the policy holds a honeytoken placeholder of a kind this Gate does not know (update the Gate)"
        )
    elif honey.key is None:
        state = KEY_INVALID if honey.error else KEY_MISSING
        problem = (
            honey.error
            or "the server derives honeytoken values on the Gate but deception.gate_derive_key is not set here"
        )
    elif declared.key_fingerprint != fingerprint(honey.key):
        state = KEY_MISMATCH
        problem = (
            f"deception.gate_derive_key differs from the server's (server fingerprint {declared.key_fingerprint[:16]}, "
            f"this Gate {honey.fingerprint}): values derived here would never trip a detector"
        )

    if state != OK:
        kept = [r for r in policy.decoys if not _route_has_placeholder(r)]
        # Refs of derived values need the key too (#29): without it there is nothing to look for. Plain ones stay.
        update: dict[str, object] = {
            "decoys": kept,
            "honey_refs": [r for r in policy.honey_refs if r.value is not None],
        }
        if snippet:
            update["html_injection"] = None
            update["html_injection_positions"] = None
        if mint_needs_key:
            update["canary_mint"] = None
        dropped = len(carrying) + int(snippet or mint_needs_key)
        return Materialized(policy.model_copy(update=update), state, problem, dropped)

    assert honey.key is not None
    key = honey.key
    update = {
        "decoys": [_resolve_route(r, key) for r in policy.decoys],
        "honey_refs": [_resolve_ref(r, key) for r in policy.honey_refs],
    }
    if snippet and policy.html_injection:
        update["html_injection"] = substitute(policy.html_injection, key)
    if mint is not None:
        update["canary_mint"] = _resolve_mint(mint, key)
    return Materialized(policy.model_copy(update=update), OK)
