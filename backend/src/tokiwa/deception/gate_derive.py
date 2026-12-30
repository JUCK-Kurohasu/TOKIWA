"""Gate-side derivation of honeytoken / AI-canary values (audit #233).

The problem: ``GET /api/v1/gate/policy`` (scope ``gate``) carried every rendered decoy body, the canary sentences and
the ``/api/internal/<value>`` landing path, i.e. the values themselves. The Gate host holds a ``gate``-scoped token, and
the Gate faces attack traffic, so a stolen token meant "read every trap and avoid it".

The fix (opt-in, ``deception.gate_derive_key``): the policy carries *placeholders* - ``{{HONEY:<slot>:<asset id>}}`` -
and a short fingerprint of the key. A value is

    format(slot, HMAC-SHA512(key, LABEL | slot | asset id))

so it needs only the key (which never travels through the policy API: environment / secret file on the server and on
each Gate) plus inputs the policy already shows. The server derives the same values for its index, so
``deception.trip`` keeps matching; the Gate substitutes them when it installs a policy (the saved copy on disk keeps
the placeholders, so a stolen Gate cache file does not reveal them either; the compiled policy in memory does).

Properties worth knowing:

* The derived values do not depend on the random token stored for the asset or on ``data_dir/deception.key``: in this
  mode the stored token is not rendered at all (it still matches if it leaks some other way).
* Rotating the key changes every value; ``gate_derive_old_keys`` keeps the retired ones matching on the server.
* Same formats as :mod:`tokiwa.deception.tokens` (alphabet, prefix, length), so the redaction guarantees still hold.
* The label is versioned: a different derivation needs a new label and a new ``HoneyDerivation.version``.
* A new *slot* needs a new version too: a Gate that does not know the slot leaves its placeholder standing and would serve
  it as text. The server says version 2 only when a policy really holds such a placeholder (:func:`version_for`), so an
  older Gate keeps everything it can resolve in the default configuration, and refuses (and reports) the rest.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from tokiwa.config import DeceptionSettings
from tokiwa.deception.tokens import _SLOT_FORMATS, Slot, _encode  # shared value formats

log = logging.getLogger(__name__)

LABEL = b"tokiwa.deception.gate-derive.v1"
FINGERPRINT_LABEL = b"tokiwa.deception.gate-derive.fingerprint.v1"
DERIVATION_VERSION = 1
DERIVATION_VERSION_DISCOVERY = 2  # the same derivation, plus the slot ``discovery`` (ADR-0010 S3)
SUPPORTED_VERSIONS = frozenset({DERIVATION_VERSION, DERIVATION_VERSION_DISCOVERY})
MIN_KEY_BYTES = 16
FINGERPRINT_CHARS = 8

_HEX = re.compile(r"^[0-9a-fA-F]+$")
# Asset ids are UUIDv7 hex (tokiwa.util.new_id). Anything else cannot be a placeholder (``--`` would also be
# rewritten inside the HTML comment of the canary snippet), so such an asset is not served in this mode.
_ID = re.compile(r"^[0-9A-Za-z_]{1,64}$")
_SLOT_NAMES = "|".join(s.value for s in Slot)
PLACEHOLDER = re.compile(r"\{\{HONEY:(" + _SLOT_NAMES + r"):([0-9A-Za-z_]{1,64})\}\}")
# Anything that looks like one, known slot or not: a policy with an unknown one must not be served as text.
ANY_PLACEHOLDER = re.compile(r"\{\{HONEY:")
# One this code cannot resolve: a slot it does not know, or a shape it does not expect.
UNKNOWN_PLACEHOLDER = re.compile(r"\{\{HONEY:(?!(?:" + _SLOT_NAMES + r"):[0-9A-Za-z_]{1,64}\}\})")
# Slots a Gate of derivation version 1 cannot resolve.
_SLOTS_SINCE_V2 = (Slot.DISCOVERY,)


class GateDeriveError(ValueError):
    """The configured key is unusable. Never carries the key (messages name the setting only)."""


def usable_id(asset_id: str) -> bool:
    return bool(_ID.match(asset_id))


def placeholder(slot: Slot, asset_id: str) -> str:
    return "{{HONEY:" + slot.value + ":" + asset_id + "}}"


def has_placeholder(text: str | None) -> bool:
    return bool(text) and ANY_PLACEHOLDER.search(text or "") is not None


def has_unknown_placeholder(text: str | None) -> bool:
    """A placeholder :func:`substitute` would leave standing."""
    return bool(text) and UNKNOWN_PLACEHOLDER.search(text or "") is not None


def version_for(texts: Iterable[str | None]) -> int:
    """The derivation version a Gate must understand to resolve every placeholder in ``texts`` (all the policy holds)."""
    marks = tuple("{{HONEY:" + s.value + ":" for s in _SLOTS_SINCE_V2)
    newer = any(t and any(mark in t for mark in marks) for t in texts)
    return DERIVATION_VERSION_DISCOVERY if newer else DERIVATION_VERSION


def derive_value(key: bytes, asset_id: str, slot: Slot) -> str:
    """The value of ``slot`` for the asset ``asset_id`` under ``key``."""
    prefix, alphabet, length = _SLOT_FORMATS[slot]
    digest = hmac.new(
        key, LABEL + b"\x00" + slot.value.encode() + b"\x00" + asset_id.encode(), hashlib.sha512
    )
    return prefix + _encode(digest.digest(), alphabet, length)


def fingerprint(key: bytes) -> str:
    """A check value of ``key`` for comparing server and Gate (not the key; 32 bits of an HMAC of a fixed label)."""
    return hmac.new(key, FINGERPRINT_LABEL, hashlib.sha256).hexdigest()[:FINGERPRINT_CHARS]


def parse_key(text: str) -> bytes:
    """One hex key of at least :data:`MIN_KEY_BYTES` bytes. Raises :class:`GateDeriveError` without echoing ``text``."""
    t = text.strip()
    if not t or not _HEX.match(t) or len(t) % 2 or len(t) < 2 * MIN_KEY_BYTES:
        raise GateDeriveError(f"expected a hex key of at least {MIN_KEY_BYTES} bytes")
    return bytes.fromhex(t)


@dataclass(frozen=True, slots=True)
class GateKeys:
    """Active key (what the policy is rendered / served with) and retired ones (matched on the server only)."""

    active: bytes
    old: tuple[bytes, ...] = ()
    fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "fingerprint", fingerprint(self.active))

    def all(self) -> tuple[bytes, ...]:
        return (self.active, *self.old)


def load_gate_keys(cfg: DeceptionSettings) -> GateKeys | None:
    """The keys configured in ``deception.gate_derive_key`` / ``gate_derive_old_keys``; None = derivation is off.

    Raises :class:`GateDeriveError` when a key is set but unusable: a typo must not silently turn the protection off
    (nor, on the server, silently stop detection), so callers decide what to refuse and say so.
    """
    raw = cfg.gate_derive_key.get_secret_value() if cfg.gate_derive_key is not None else ""
    if not raw.strip():
        return None
    try:
        active = parse_key(raw)
    except GateDeriveError as exc:
        raise GateDeriveError(f"deception.gate_derive_key is unusable: {exc}") from None
    old: list[bytes] = []
    if cfg.gate_derive_old_keys is not None:
        for part in re.split(r"[\s,]+", cfg.gate_derive_old_keys.get_secret_value().strip()):
            if not part:
                continue
            try:
                key = parse_key(part)
            except GateDeriveError as exc:
                raise GateDeriveError(f"deception.gate_derive_old_keys is unusable: {exc}") from None
            if key != active and key not in old:
                old.append(key)
    return GateKeys(active, tuple(old))


def substitute(text: str, key: bytes) -> str:
    """``text`` with every placeholder replaced by its derived value."""
    if "{{HONEY:" not in text:
        return text
    return PLACEHOLDER.sub(lambda m: derive_value(key, m.group(2), Slot(m.group(1))), text)


def check() -> dict[str, object]:
    """State for ``GET /api/v1/health`` (settings only: no I/O, never raises)."""
    from tokiwa.config import get_settings

    cfg = get_settings().deception
    if not cfg.enabled:
        return {"status": "ok", "mode": "off"}
    try:
        keys = load_gate_keys(cfg)
    except GateDeriveError as exc:
        return {
            "status": "degraded",
            "mode": "invalid_key",
            "detail": f"{exc}; the Gate policy carries no decoys until it is fixed",
        }
    if keys is None:
        return {
            "status": "warning",
            "mode": "values_in_policy",
            "detail": (
                "the Gate policy carries the honeytoken / AI-canary values: a leaked gate-scoped API token reveals "
                "them. Set deception.gate_derive_key on the server and every Gate (docs/deception.md, section 6)"
            ),
        }
    return {"status": "ok", "mode": "derived", "key_fingerprint": keys.fingerprint, "old_keys": len(keys.old)}
