"""Gate side of the derived honeytoken / canary values (audit #233, :mod:`tokiwa.deception.gate_derive`).

When the server runs with ``deception.gate_derive_key`` its policy holds ``{{HONEY:<slot>:<asset id>}}`` placeholders
(decoy paths and bodies, the HTML snippet) and ``honey_derivation.key_fingerprint``. The Gate holds the same key (its own
setting, never read from the policy) and fills the placeholders in when it installs a policy:

* the fingerprints match            -> values are derived and substituted;
* the Gate has no (usable) key      -> the items with placeholders are not served and the server is told;
* the fingerprints differ           -> the same: values derived with another key would never trip a detector, and
                                       serving them would only look like a working trap;
* placeholders without a declaration (or of a version this Gate does not know) -> not served either.

Whatever the case, a placeholder is never served as text. Content without placeholders is served as before.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from tokiwa.config import ConfigError, DeceptionSettings, strict_config_enabled
from tokiwa.deception.gate_derive import (
    DERIVATION_VERSION,
    GateDeriveError,
    derive_value,
    fingerprint,
    has_placeholder,
    load_gate_keys,
    substitute,
)
from tokiwa.deception.tokens import Slot
from tokiwa.schemas.honey import HoneyRef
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


def _route_has_placeholder(route: DecoyRoute) -> bool:
    return has_placeholder(route.path) or has_placeholder(route.body)


def _resolve_ref(ref: HoneyRef, key: bytes) -> HoneyRef:
    """A derived ref (no value in the policy) gets its value from the Gate's key; an unknown slot gets none."""
    if ref.value is not None:
        return ref
    try:
        return ref.model_copy(update={"value": derive_value(key, ref.asset_id, Slot(ref.slot))})
    except ValueError:
        return ref


def materialize(policy: GatePolicy, honey: HoneyKey) -> Materialized:
    """Resolve the placeholders of ``policy`` with the Gate's key. Pure; the input is not modified."""
    carrying = [r for r in policy.decoys if _route_has_placeholder(r)]
    snippet = has_placeholder(policy.html_injection)
    declared = policy.honey_derivation
    if not carrying and not snippet:
        return Materialized(policy, OK if declared is not None and honey.key is not None else OFF)

    problem: str | None = None
    state = OK
    if declared is None or declared.version != DERIVATION_VERSION:
        state = UNSUPPORTED
        problem = (
            "the policy holds honeytoken placeholders but no derivation this Gate understands "
            f"(honey_derivation: {'missing' if declared is None else f'version {declared.version}'})"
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
        return Materialized(policy.model_copy(update=update), state, problem, len(carrying) + int(snippet))

    assert honey.key is not None
    key = honey.key
    routes = [
        r.model_copy(update={"path": substitute(r.path, key), "body": substitute(r.body, key)})
        if _route_has_placeholder(r)
        else r
        for r in policy.decoys
    ]
    update = {"decoys": routes, "honey_refs": [_resolve_ref(r, key) for r in policy.honey_refs]}
    if snippet and policy.html_injection:
        update["html_injection"] = substitute(policy.html_injection, key)
    return Materialized(policy.model_copy(update=update), OK)
