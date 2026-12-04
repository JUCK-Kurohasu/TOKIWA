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
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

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


def reset_cache() -> None:
    _cache.clear()
