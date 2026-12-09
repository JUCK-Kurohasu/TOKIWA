"""Encryption of the API keys kept in ``settings_kv["llm.config"]`` (audit #228). OWNER: llm module.

Why: the overlay row used to hold ``anthropic_api_key`` / ``openai_api_key`` in plaintext, so a copy of the database
(a backup, a leaked dump, a read-only SQL injection) was also a copy of the LLM account. Now the DB holds ciphertext
and the key that opens it lives in a file next to (not inside) the database.

- **Key: ``data_dir/llm.key``** (decision 2026-12-09, the same split as ``deception.key`` in #68): a key ring, one hex
  key per line (``#`` comments allowed); the **first** key encrypts, **every** key is tried when opening. Created on
  first use with a random 32-byte key (mode 0600, atomically like ``secret.key``). It does not depend on the JWT
  signing key, so rotating ``secret.key`` after a suspected leak no longer makes the stored LLM keys unreadable.
- **Format ``enc:v2:<base64(nonce || ciphertext+tag)>``**: AES-256-GCM, key = HKDF-SHA256(ring key,
  info=:data:`RING_LABEL`). The field name is the AAD, so a ciphertext copied from one field into the other does not
  open.
- ``enc:v1:`` values (#228 before the split) were encrypted with HKDF-SHA256(``secret_key()``,
  info=:data:`LEGACY_LABEL`). They are still read; :func:`open_secret` reports them as *stale*, and
  :mod:`tokiwa.llm.settings` rewrites them as ``enc:v2`` at startup - automatically, while the current ``secret.key``
  still opens them. The same rewrite happens for a value opened with an older ring key (after a rotation) and for a
  legacy **plaintext** row (no ``enc:`` prefix).
- ``llm.key`` that cannot be created, read or parsed never blocks saving: encryption falls back to ``enc:v1``
  (``secret.key``) with an ERROR log, and those rows move to ``enc:v2`` once the file is usable again.
- **If the key changed** (``llm.key`` deleted / regenerated, a restore without it; for an ``enc:v1`` value, a
  different ``secret.key``) the value cannot be opened: :func:`decrypt_secret` raises :class:`KeyUnreadableError`.
  The caller must not fall back to mock or crash; the stored ciphertext is kept (it opens again if the old key comes
  back) and the UI asks for the key to be entered again.

Limits (said in docs/security/llm-safety.md too): this protects a copy of the database, not the running process.
Anyone who has both the DB and ``llm.key`` (a full backup made by ``tokiwa backup`` holds both) can open the keys, and
whoever can read ``secret.key`` in ``data_dir`` can usually read ``llm.key`` too: the split is about rotation and
purpose separation, not a second wall. Rotate: put a new key on the first line and keep the old one until the next
start has logged the rewrite, then remove the old line.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import logging
import os
import re
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from tokiwa.config import get_settings

log = logging.getLogger(__name__)

PREFIX_V1 = "enc:v1:"  # key derived from secret.key (before 2026-12-09): read and rewritten, never written unless llm.key is unusable
PREFIX_V2 = "enc:v2:"  # key from data_dir/llm.key
LEGACY_LABEL = b"tokiwa/llm.config/api-key/v1"
RING_LABEL = b"tokiwa/llm.config/api-key/v2"
KEY_FILE_NAME = "llm.key"
MIN_KEY_BYTES = 16
_NONCE_BYTES = 12
_ENCRYPTED = re.compile(r"^enc:v[0-9]+:")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_HEADER = (
    "# TOKIWA key ring for the LLM API keys stored from the UI (docs/security/llm-safety.md section 8).\n"
    "# One hex key per line. First line = active key (encrypts); every key is still tried when reading.\n"
    "# Back this file up with the database: without it the stored LLM API keys have to be entered again.\n"
)
_logged: set[str] = set()

# Fields whose stored value could not be opened with the current secret key, for the gateway that is running now
# (set by tokiwa.llm.settings when it builds the gateway; read by the providers for their error message).
_unreadable: frozenset[str] = frozenset()


class KeyUnreadableError(RuntimeError):
    """A stored API key cannot be decrypted with the current ``secret.key``: it has to be entered again."""


def unreadable_message(fields: list[str] | frozenset[str] | set[str]) -> str:
    names = ", ".join(sorted(fields))
    return (
        f"the stored LLM API key ({names}) cannot be read: data_dir/llm.key (for a value saved before that file "
        "existed: secret.key or server.secret_key) differs from the one it was saved with. Enter the API key again "
        "on the LLM settings page (PUT /api/v1/llm/config), or restore the original llm.key"
    )


def set_unreadable(fields: frozenset[str]) -> None:
    global _unreadable
    _unreadable = frozenset(fields)


def unreadable_fields() -> frozenset[str]:
    return _unreadable


def is_encrypted(value: object) -> bool:
    return isinstance(value, str) and _ENCRYPTED.match(value) is not None


# ------------------------------------------------------------------------------------------------ the key ring
def _log_once(level: int, msg: str, *args: object) -> None:
    """The ring is read on every encrypt / decrypt: say a lasting problem once per process, not on every call."""
    text = msg % args
    if text not in _logged:
        _logged.add(text)
        log.log(level, "%s", text)


def key_file() -> Path:
    return Path(get_settings().server.data_dir) / KEY_FILE_NAME


def parse_keyring(text: str) -> list[bytes]:
    """Keys in file order. Raises ValueError on a malformed line (a typo must not silently drop a key)."""
    keys: list[bytes] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not _HEX.match(line) or len(line) % 2 or len(line) < 2 * MIN_KEY_BYTES:
            raise ValueError(f"line {n}: expected a hex key of at least {MIN_KEY_BYTES} bytes")
        key = bytes.fromhex(line)
        if key not in keys:
            keys.append(key)
    return keys


def keyring() -> list[bytes]:
    """Active key first. Creates ``data_dir/llm.key`` (a random key) when missing.

    Returns ``[]`` when the file cannot be created, read or parsed (logged once): callers then fall back to the key
    derived from ``secret.key`` (``enc:v1``) so saving a key keeps working.
    """
    from tokiwa.auth.files import create_private_file

    path = key_file()
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        try:
            if create_private_file(path, _HEADER + secrets.token_hex(32) + "\n"):
                log.info("llm: created %s (the key that encrypts the LLM API keys stored from the UI)", path)
            text = path.read_text(encoding="utf-8")  # ours, or the one a concurrent process created first
        except OSError as exc:
            _log_once(
                logging.ERROR, "llm: cannot create %s (%s); using the key derived from secret.key", path, exc
            )
            return []
    except OSError as exc:
        _log_once(logging.ERROR, "llm: cannot read %s (%s); using the key derived from secret.key", path, exc)
        return []
    try:
        keys = parse_keyring(text)
    except ValueError as exc:
        _log_once(
            logging.ERROR, "llm: %s is malformed (%s); using the key derived from secret.key", path, exc
        )
        return []
    if not keys:
        _log_once(logging.ERROR, "llm: %s holds no key; using the key derived from secret.key", path)
        return []
    with contextlib.suppress(OSError):
        if path.stat().st_mode & 0o077:
            _log_once(
                logging.WARNING, "%s is readable by other users; restrict it with: chmod 600 %s", path, path
            )
    return keys


def _ring_aead(key: bytes) -> AESGCM:
    okm = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=RING_LABEL).derive(key)
    return AESGCM(okm)


def _legacy_aead() -> AESGCM:
    from tokiwa.auth.security import secret_key

    try:
        secret = secret_key()
    except RuntimeError as exc:  # empty / too short secret.key: same remedy as a changed key
        raise KeyUnreadableError(str(exc)) from None
    okm = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=LEGACY_LABEL).derive(secret.encode())
    return AESGCM(okm)


def _seal(prefix: str, aead: AESGCM, field: str, plain: str) -> str:
    nonce = os.urandom(_NONCE_BYTES)
    ct = aead.encrypt(nonce, plain.encode(), field.encode())
    return prefix + base64.urlsafe_b64encode(nonce + ct).decode()


def _open(aead: AESGCM, blob: bytes, field: str) -> str:
    return aead.decrypt(blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], field.encode()).decode()


# ------------------------------------------------------------------------------------------------ public API
def encrypt_secret(field: str, plain: str) -> str:
    """``plain`` -> ``enc:v2:...`` for ``field`` (``enc:v1:...`` while ``llm.key`` is unusable).

    Raises :class:`KeyUnreadableError` only when neither ``llm.key`` nor ``secret.key`` is usable.
    """
    ring = keyring()
    if ring:
        return _seal(PREFIX_V2, _ring_aead(ring[0]), field, plain)
    return _seal(PREFIX_V1, _legacy_aead(), field, plain)


def open_secret(field: str, stored: str) -> tuple[str, bool]:
    """``(plaintext, stale)`` of a stored value. ``stale``: it should be rewritten (:func:`encrypt_secret`) because it
    is plaintext, ``enc:v1`` while ``llm.key`` is usable, or ``enc:v2`` under a ring key that is not the active one.

    Raises :class:`KeyUnreadableError` when the value is encrypted but no current key opens it.
    """
    if not is_encrypted(stored):
        return stored, True
    unreadable = KeyUnreadableError(unreadable_message({field}))
    try:
        blob = base64.urlsafe_b64decode(stored.split(":", 2)[2].encode())
    except (binascii.Error, ValueError):
        raise unreadable from None
    try:
        if stored.startswith(PREFIX_V2):
            for index, key in enumerate(keyring()):
                with contextlib.suppress(InvalidTag):
                    return _open(_ring_aead(key), blob, field), index > 0
            raise unreadable
        if stored.startswith(PREFIX_V1):
            return _open(_legacy_aead(), blob, field), bool(keyring())
    except (InvalidTag, ValueError, UnicodeDecodeError):
        raise unreadable from None
    raise unreadable  # an unknown enc:vN written by a newer release


def decrypt_secret(field: str, stored: str) -> str:
    """The plaintext of a stored value (a legacy plaintext value is returned unchanged).

    Raises :class:`KeyUnreadableError` when the value is encrypted but does not open with the current keys.
    """
    return open_secret(field, stored)[0]
