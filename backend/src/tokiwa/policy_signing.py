"""Signature of the Gate policy (audit #139): the server signs, the Gate verifies against a pinned public key.

Why: the policy decides what the protected site answers - blocks, decoy pages, an HTML snippet inserted into every
page. Over a network the Gate cannot fully trust (plain http://, a TLS-intercepting proxy, a hijacked DNS name) whoever
answers ``GET /api/v1/gate/policy`` could rewrite the site. TLS alone authenticates the *connection*; this signs the
*content*, so a Gate that has the server's public key pinned also rejects a tampered saved copy
(``gate.policy_cache_file``). It does not prove freshness: a recorded older response still carries a valid signature.
The Gate reports one whose ``generated_at`` is older than the policy in force (``PolicyManager._check_rollback``,
audit #139 (5)) but applies it.

What is signed: the **bytes of the response body exactly as sent**, prefixed with :data:`DOMAIN` (so the key can never
be coaxed into signing something else that happens to be the same bytes). The Gate verifies ``response.content``
*before* parsing it; nothing is re-serialised, so no JSON canonicalisation is involved. Ed25519 (``cryptography``).

Headers on the policy response::

    X-Tokiwa-Policy-Key-Id:    first 16 hex digits of SHA-256(raw public key)
    X-Tokiwa-Policy-Signature: base64 (standard) of the 64-byte signature

Server key: ``<server.data_dir>/gate-policy-signing.key`` (PKCS#8 PEM, mode 0600, created on first use the same way as
``secret.key``). Delete it to rotate; every pinned Gate then rejects the server until it is given the new public key
(pin both while switching: the pin accepts several keys). A lost key has the same effect - back the file up with the
database. The public key is printed by ``tokiwa gate policy-key`` and ``GET /api/v1/gate/policy-key`` (admin).

Hybrid with ML-DSA-65 (issue #244, FIPS 204)
--------------------------------------------
A forged signature is only a threat *when the forger has a quantum computer* (Shor against the pinned Ed25519 key), and
the pinned key lives long and is slow to replace on every Gate. So the server can sign with a second, post-quantum key
and a Gate can pin it. The rules, all of them deliberate:

- **AND, not OR.** A Gate whose pin contains an ``mldsa65:`` entry accepts a policy only if *both* an Ed25519 and an
  ML-DSA-65 signature verify. (Within one algorithm several pinned keys are alternatives - that is key rotation.)
- **Not in a header.** An ML-DSA-65 signature is 3309 bytes (about 4.4 KB base64); a proxy in front of the server may cap
  response headers at 4-8 KB and answer 502. A Gate that wants it sends ``X-Tokiwa-Policy-Envelope: 1``; the server then
  answers with an *envelope* body (:func:`build_envelope`): the exact policy bytes (``policy_b64``) plus both signatures
  and the ML-DSA public key. Gates that do not ask (old Gates, Ed25519-only pins, no pin) get today's response, byte for
  byte: that is the migration path.
- **Pin = fingerprint.** ``mldsa65:<64 hex>`` is the SHA-256 of the raw 1952-byte public key, which the envelope carries;
  the Gate compares the served key with the fingerprint before it verifies anything with it.
- **Domain separation** with the FIPS 204 context string :data:`MLDSA_CONTEXT` (``sign(data, context=...)``); the
  Ed25519 signature keeps the :data:`DOMAIN` prefix.
- **No fallback.** A Gate with an ML-DSA pin never falls back to the header-only form: a response that is not a complete
  envelope is refused (``envelope_missing`` / ``mldsa_signature_missing``), so stripping the ML-DSA half does not downgrade it.
- The server signs with ML-DSA only when ``<server.data_dir>/gate-policy-signing-mldsa65.key`` exists (create it with
  ``tokiwa gate policy-key --mldsa``). ML-DSA needs a ``cryptography`` build that has it (a distro package linked against
  an old system OpenSSL may not): that is only an error when ML-DSA is configured or pinned.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import logging
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

log = logging.getLogger(__name__)

KEY_FILE_NAME = "gate-policy-signing.key"
SIGNATURE_HEADER = "X-Tokiwa-Policy-Signature"
KEY_ID_HEADER = "X-Tokiwa-Policy-Key-Id"
DOMAIN = b"tokiwa-gate-policy-v1\n"
ALGORITHM = "ed25519"
_PREFIX = f"{ALGORITHM}:"

# Why a body was not accepted (Gate stats / health ``last_rejection``).
MISSING = "signature_missing"
MALFORMED = "signature_malformed"
UNKNOWN_KEY = "unknown_key_id"
INVALID = "signature_invalid"
# Hybrid (ML-DSA-65) reasons. ``envelope_missing`` = an ML-DSA pin got a plain (header-only) answer.
ENVELOPE_MISSING = "envelope_missing"
ENVELOPE_MALFORMED = "envelope_malformed"
MLDSA_MISSING = "mldsa_signature_missing"
MLDSA_MALFORMED = "mldsa_malformed"
MLDSA_KEY_UNPINNED = "mldsa_key_not_pinned"
MLDSA_INVALID = "mldsa_signature_invalid"
MLDSA_UNAVAILABLE = "mldsa_unavailable"

MLDSA_ALGORITHM = "mldsa65"
_MLDSA_PREFIX = f"{MLDSA_ALGORITHM}:"
MLDSA_KEY_FILE_NAME = "gate-policy-signing-mldsa65.key"
MLDSA_CONTEXT = b"tokiwa-gate-policy-v1"  # FIPS 204 context string: domain separation (<= 255 bytes)
MLDSA65_PUBLIC_KEY_BYTES = 1952
MLDSA65_SIGNATURE_BYTES = 3309
ENVELOPE_REQUEST_HEADER = "X-Tokiwa-Policy-Envelope"
ENVELOPE_MEDIA_TYPE = "application/vnd.tokiwa.policy-envelope+json"
ENVELOPE_FORMAT = 1
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class MLDSAUnavailable(RuntimeError):
    """ML-DSA-65 cannot be used in this process (``cryptography`` without it, or a backend that lacks FIPS 204)."""


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id_of(key: Ed25519PublicKey) -> str:
    return hashlib.sha256(_raw_public(key)).hexdigest()[:16]


def public_key_text(key: Ed25519PublicKey) -> str:
    """The form operators copy into ``gate.policy_public_key``: ``ed25519:<base64 of the 32-byte key>``."""
    return _PREFIX + base64.b64encode(_raw_public(key)).decode("ascii")


@dataclass(frozen=True, slots=True)
class PinnedKey:
    key_id: str
    public: Ed25519PublicKey


def parse_public_keys(text: str) -> list[PinnedKey]:
    """Pinned keys from a setting value or a file: one per line or separated by commas / spaces, ``#`` comments.

    Each is ``ed25519:<base64>`` (the ``ed25519:`` prefix is optional). Raises ``ValueError`` on anything else: a
    typo must never leave the Gate with fewer keys than the operator thinks (or none: that would silently turn
    verification off).
    """
    keys: list[PinnedKey] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        for token in re.split(r"[,\s]+", line.strip()):
            if not token:
                continue
            raw_b64 = token[len(_PREFIX) :] if token.lower().startswith(_PREFIX) else token
            try:
                raw = base64.b64decode(raw_b64, validate=True)
                public = Ed25519PublicKey.from_public_bytes(raw)
            except (binascii.Error, ValueError) as exc:
                raise ValueError(
                    f"not an Ed25519 public key (expected ed25519:<base64 of 32 bytes>): {token[:12]}..."
                ) from exc
            pinned = PinnedKey(key_id_of(public), public)
            if all(k.key_id != pinned.key_id for k in keys):
                keys.append(pinned)
    return keys


def sign_body(key: Ed25519PrivateKey, body: bytes) -> str:
    return base64.b64encode(key.sign(DOMAIN + body)).decode("ascii")


def signature_headers(key: Ed25519PrivateKey, body: bytes) -> dict[str, str]:
    return {
        KEY_ID_HEADER: key_id_of(key.public_key()),
        SIGNATURE_HEADER: sign_body(key, body),
    }


def verify_body(
    pinned: list[PinnedKey], body: bytes, signature_b64: str | None, key_id: str | None
) -> str | None:
    """None when ``body`` is signed by one of the ``pinned`` keys, else the reason (:data:`MISSING` ...)."""
    if not signature_b64:
        return MISSING
    try:
        signature = base64.b64decode(signature_b64.strip(), validate=True)
    except (binascii.Error, ValueError):
        return MALFORMED
    if len(signature) != 64:
        return MALFORMED
    candidates = [k for k in pinned if key_id is None or k.key_id == key_id.strip().lower()]
    if not candidates:
        return UNKNOWN_KEY
    for k in candidates:
        with contextlib.suppress(InvalidSignature):
            k.public.verify(signature, DOMAIN + body)
            return None
    return INVALID


# ------------------------------------------------------------------------------------------- hybrid (ML-DSA-65)
def _mldsa() -> Any:
    """The ``mldsa`` module of ``cryptography``, or :class:`MLDSAUnavailable` with a message the operator can act on."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError as exc:
        raise MLDSAUnavailable(
            "this cryptography build has no ML-DSA (needs cryptography >= 51 linked against a FIPS 204-capable "
            "OpenSSL); install the wheel from PyPI instead of a distribution package"
        ) from exc
    return mldsa


def ensure_mldsa_available() -> None:
    """Raise :class:`MLDSAUnavailable` unless ML-DSA-65 really signs and verifies here (a start-up probe, ~1 ms)."""
    mldsa = _mldsa()
    try:
        key = mldsa.MLDSA65PrivateKey.generate()
        sig = key.sign(b"tokiwa", context=MLDSA_CONTEXT)
        key.public_key().verify(sig, b"tokiwa", context=MLDSA_CONTEXT)
    except (UnsupportedAlgorithm, AttributeError, InvalidSignature) as exc:
        raise MLDSAUnavailable(
            f"ML-DSA-65 is not usable with this cryptography / OpenSSL build ({type(exc).__name__}); install the "
            "cryptography wheel from PyPI (>= 51), or remove the mldsa65 pin / key file"
        ) from exc


def mldsa_fingerprint(public_raw: bytes) -> str:
    """SHA-256 (64 lowercase hex) of the raw 1952-byte ML-DSA-65 public key: what an operator pins."""
    return hashlib.sha256(public_raw).hexdigest()


def mldsa_public_raw(public: Any) -> bytes:
    raw: bytes = public.public_bytes_raw()
    return raw


def mldsa_pin_text(public: Any) -> str:
    return _MLDSA_PREFIX + mldsa_fingerprint(mldsa_public_raw(public))


@dataclass(frozen=True, slots=True)
class Pins:
    """What the operator pinned: Ed25519 keys and/or ML-DSA-65 fingerprints (alternatives within one algorithm)."""

    ed25519: list[PinnedKey] = field(default_factory=list)
    mldsa65: list[str] = field(default_factory=list)  # lowercase 64-hex fingerprints

    def __bool__(self) -> bool:
        return bool(self.ed25519 or self.mldsa65)


def _pin_tokens(text: str) -> Iterator[str]:
    for line in text.splitlines():
        for token in re.split(r"[,\s]+", line.split("#", 1)[0].strip()):
            if token:
                yield token


def parse_pins(text: str) -> Pins:
    """Like :func:`parse_public_keys`, and also ``mldsa65:<64 hex>`` entries (the SHA-256 of the public key).

    Raises ``ValueError`` for anything else, and for a fingerprint that is not exactly 64 hex digits: a typo must not
    leave the Gate with a pin that can never match (or, worse, with fewer pins than the operator thinks).
    """
    ed_tokens: list[str] = []
    prints: list[str] = []
    for token in _pin_tokens(text):
        if token.lower().startswith(_MLDSA_PREFIX):
            fp = token[len(_MLDSA_PREFIX) :].lower()
            if not _HEX64.match(fp):
                raise ValueError(
                    "not an ML-DSA-65 pin (expected mldsa65:<64 hex digits, the SHA-256 of the public key>): "
                    f"{token[:16]}..."
                )
            if fp not in prints:
                prints.append(fp)
        else:
            ed_tokens.append(token)
    return Pins(parse_public_keys("\n".join(ed_tokens)), prints)


@dataclass(frozen=True, slots=True)
class Bundle:
    """The signatures that came with one policy body (header form: Ed25519 only; envelope: both)."""

    ed_key_id: str | None = None
    ed_signature: str | None = None
    mldsa_public_key: str | None = None  # base64 of the raw 1952-byte key
    mldsa_signature: str | None = None  # base64 of the 3309-byte signature


def build_envelope(ed_key: Ed25519PrivateKey, mldsa_key: MLDSA65PrivateKey, body: bytes) -> bytes:
    """The hybrid answer body: the exact policy bytes plus the Ed25519 and ML-DSA-65 signatures over them.

    ``policy_b64`` carries the bytes that were signed, so nothing is re-serialised and no canonical JSON is needed.
    The Ed25519 signature is the same as the header form (``DOMAIN + body``); ML-DSA signs ``body`` with
    :data:`MLDSA_CONTEXT`. The ML-DSA public key travels with it; the Gate trusts it only if its fingerprint is pinned.
    """
    doc = {
        "format": ENVELOPE_FORMAT,
        "policy_b64": base64.b64encode(body).decode("ascii"),
        "ed25519": {
            "key_id": key_id_of(ed_key.public_key()),
            "signature": sign_body(ed_key, body),
        },
        "mldsa65": {
            "public_key": base64.b64encode(mldsa_public_raw(mldsa_key.public_key())).decode("ascii"),
            "signature": base64.b64encode(mldsa_key.sign(body, context=MLDSA_CONTEXT)).decode("ascii"),
        },
    }
    return json.dumps(doc, separators=(",", ":")).encode("ascii")


def open_envelope(raw: bytes) -> tuple[bytes, Bundle] | None:
    """(policy bytes, signatures) of an envelope body; ``None`` if ``raw`` is not an envelope at all.

    A plain policy body (the header-only form) is "not an envelope" - the caller decides what that means. Raises
    ``ValueError`` for something that claims to be an envelope but is damaged.
    """
    if raw.lstrip()[:1] != b"{":
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(doc, dict) or "policy_b64" not in doc or "format" not in doc:
        return None
    if doc["format"] != ENVELOPE_FORMAT:
        raise ValueError(f"unknown envelope format {doc['format']!r}")
    try:
        body = base64.b64decode(doc["policy_b64"], validate=True)
    except (TypeError, binascii.Error, ValueError) as exc:
        raise ValueError("policy_b64 is not base64") from exc
    return body, bundle_of(doc)


def bundle_of(doc: dict[str, Any]) -> Bundle:
    """The signature fields of an envelope / saved-policy document; wrong types read as absent (never raise)."""

    def text(section: object, name: str) -> str | None:
        value = section.get(name) if isinstance(section, dict) else None
        return value if isinstance(value, str) else None

    ed, ml = doc.get("ed25519"), doc.get("mldsa65")
    return Bundle(text(ed, "key_id"), text(ed, "signature"), text(ml, "public_key"), text(ml, "signature"))


def verify_mldsa(
    pinned: list[str], body: bytes, public_b64: str | None, signature_b64: str | None
) -> str | None:
    """None when ``body`` carries a valid ML-DSA-65 signature by a key whose fingerprint is in ``pinned``."""
    if not public_b64 or not signature_b64:
        return MLDSA_MISSING
    try:
        public = base64.b64decode(public_b64.strip(), validate=True)
        signature = base64.b64decode(signature_b64.strip(), validate=True)
    except (binascii.Error, ValueError):
        return MLDSA_MALFORMED
    if len(public) != MLDSA65_PUBLIC_KEY_BYTES or len(signature) != MLDSA65_SIGNATURE_BYTES:
        return MLDSA_MALFORMED
    # The served key is only a candidate until its fingerprint matches a pin: a signature by any other key proves nothing.
    if mldsa_fingerprint(public) not in pinned:
        return MLDSA_KEY_UNPINNED
    try:
        _mldsa().MLDSA65PublicKey.from_public_bytes(public).verify(signature, body, context=MLDSA_CONTEXT)
    except InvalidSignature:
        return MLDSA_INVALID
    except (MLDSAUnavailable, UnsupportedAlgorithm):
        return MLDSA_UNAVAILABLE
    except ValueError:
        return MLDSA_MALFORMED
    return None


def verify_hybrid(pins: Pins, body: bytes, bundle: Bundle) -> str | None:
    """None when every algorithm in ``pins`` verified ``body`` (AND across algorithms), else the first reason.

    With no ML-DSA pin this is exactly :func:`verify_body` over the Ed25519 half. With one, a missing, mismatching or
    invalid half in either algorithm refuses the policy; there is no "good enough with one of them".
    """
    reason = verify_body(pins.ed25519, body, bundle.ed_signature, bundle.ed_key_id)
    if reason is not None or not pins.mldsa65:
        return reason
    return verify_mldsa(pins.mldsa65, body, bundle.mldsa_public_key, bundle.mldsa_signature)


# ------------------------------------------------------------------------------------------- server side
_cache: dict[Path, tuple[tuple[int, int], Ed25519PrivateKey]] = {}


def key_file(data_dir: Path) -> Path:
    return Path(data_dir) / KEY_FILE_NAME


def _read_key(path: Path) -> Ed25519PrivateKey | None:
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    loaded = serialization.load_pem_private_key(data, password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 private key")
    return loaded


def load_signing_key(data_dir: Path, *, create: bool = True) -> Ed25519PrivateKey | None:
    """The server's policy signing key; created (0600, atomically) when missing and ``create`` is set.

    Re-read when the file changes (rotation without a restart). Raises ``OSError`` / ``ValueError`` when the
    directory is not writable or the file is unusable - callers on the request path must not let that stop policy
    delivery (an unsigned policy is served and the error logged; pinned Gates then keep their last policy).
    """
    from tokiwa.auth.files import create_private_file

    path = key_file(data_dir)
    key = _read_key(path)
    if key is None:
        if not create:
            return None
        fresh = Ed25519PrivateKey.generate()
        pem = fresh.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode("ascii")
        if create_private_file(path, pem):
            log.info("gate policy signing key created: %s (key id %s)", path, key_id_of(fresh.public_key()))
        key = _read_key(path)  # ours, or the one a concurrent process created first
        if key is None:
            raise ValueError(f"{path} could not be read back after creating it")
    with contextlib.suppress(OSError):
        if path.stat().st_mode & 0o077:
            log.warning("%s is readable by other users; restrict it with: chmod 600 %s", path, path)
    return key


def cached_signing_key(data_dir: Path) -> Ed25519PrivateKey:
    """:func:`load_signing_key` without re-parsing the PEM on every request (checked by inode + mtime)."""
    path = key_file(data_dir)
    try:
        st = os.stat(path)
        stamp = (st.st_ino, st.st_mtime_ns)
    except FileNotFoundError:
        stamp = (0, 0)
    hit = _cache.get(path)
    if hit is not None and hit[0] == stamp and stamp != (0, 0):
        return hit[1]
    key = load_signing_key(data_dir)
    assert key is not None
    try:
        st = os.stat(path)
        _cache[path] = ((st.st_ino, st.st_mtime_ns), key)
    except OSError:
        _cache.pop(path, None)
    return key


_mldsa_cache: dict[Path, tuple[tuple[int, int], MLDSA65PrivateKey]] = {}


def mldsa_key_file(data_dir: Path) -> Path:
    return Path(data_dir) / MLDSA_KEY_FILE_NAME


def _read_mldsa_key(path: Path) -> MLDSA65PrivateKey | None:
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    mldsa = _mldsa()
    try:
        loaded = serialization.load_pem_private_key(data, password=None)
    except UnsupportedAlgorithm as exc:
        raise MLDSAUnavailable(
            f"{path} cannot be loaded: this cryptography / OpenSSL has no ML-DSA-65"
        ) from exc
    if not isinstance(loaded, mldsa.MLDSA65PrivateKey):
        raise ValueError(f"{path} is not an ML-DSA-65 private key")
    return loaded


def load_mldsa_signing_key(data_dir: Path, *, create: bool = False) -> MLDSA65PrivateKey | None:
    """The server's ML-DSA-65 policy signing key, or ``None`` when its file does not exist (= not configured).

    Never created on the request path: ``create=True`` is for ``tokiwa gate policy-key --mldsa`` (the operator's
    decision, because a Gate can only be given the fingerprint of a key that exists). Same file rules as the Ed25519
    key: PKCS#8 PEM, mode 0600, created atomically, never logged. Raises :class:`MLDSAUnavailable` when ML-DSA cannot be
    used, ``OSError`` / ``ValueError`` for an unusable file.
    """
    from tokiwa.auth.files import create_private_file

    path = mldsa_key_file(data_dir)
    key = _read_mldsa_key(path)
    if key is None:
        if not create:
            return None
        ensure_mldsa_available()
        fresh = _mldsa().MLDSA65PrivateKey.generate()
        pem = fresh.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode("ascii")
        if create_private_file(path, pem):
            log.info(
                "gate policy ML-DSA-65 signing key created: %s (fingerprint %s)",
                path,
                mldsa_fingerprint(mldsa_public_raw(fresh.public_key()))[:16],
            )
        key = _read_mldsa_key(path)  # ours, or the one a concurrent process created first
        if key is None:
            raise ValueError(f"{path} could not be read back after creating it")
    with contextlib.suppress(OSError):
        if path.stat().st_mode & 0o077:
            log.warning("%s is readable by other users; restrict it with: chmod 600 %s", path, path)
    return key


def cached_mldsa_signing_key(data_dir: Path) -> MLDSA65PrivateKey | None:
    """:func:`load_mldsa_signing_key` (never creating) without re-parsing the PEM on every request (inode + mtime)."""
    path = mldsa_key_file(data_dir)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        _mldsa_cache.pop(path, None)
        return None
    stamp = (st.st_ino, st.st_mtime_ns)
    hit = _mldsa_cache.get(path)
    if hit is not None and hit[0] == stamp:
        return hit[1]
    key = load_mldsa_signing_key(data_dir)
    if key is None:
        return None
    _mldsa_cache[path] = (stamp, key)
    return key


def reset_cache() -> None:
    _cache.clear()
    _mldsa_cache.clear()
