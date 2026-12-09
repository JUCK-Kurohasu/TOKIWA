"""Encryption of the API keys kept in ``settings_kv["llm.config"]`` (audit #228). OWNER: llm module.

Why: the overlay row used to hold ``anthropic_api_key`` / ``openai_api_key`` in plaintext, so a copy of the database
(a backup, a leaked dump, a read-only SQL injection) was also a copy of the LLM account. Now the DB holds
``enc:v1:<base64(nonce || ciphertext+tag)>``; the key that opens it lives in ``secret.key`` (or
``server.secret_key``), which is a different file from the database.

- **AES-256-GCM**, key = HKDF-SHA256(``secret_key()``, info=:data:`KEY_LABEL`). The purpose label makes the derived key
  differ from the JWT signing key (the same secret is used as HKDF input only, never directly) and from any other
  future derived key. The field name is the AAD, so a ciphertext copied from one field into the other does not open.
- A stored value without the ``enc:v1:`` prefix is a legacy **plaintext** row: it is read as is and
  :mod:`tokiwa.llm.settings` writes it back encrypted (migration), so an upgrade needs no manual step.
- **If the key changed** (``secret.key`` deleted / regenerated / rotated, a restore without it, a different
  ``server.secret_key``) the value cannot be opened: :func:`decrypt_secret` raises :class:`KeyUnreadableError`. The
  caller must not fall back to mock or crash; the stored ciphertext is kept (it opens again if the old secret comes
  back) and the UI asks for the key to be entered again.

Limits (said in docs/security/llm-safety.md too): this protects a copy of the database, not the running process, and
anyone who has both the DB and ``secret.key`` (a full backup made by ``tokiwa backup`` holds both) can open the keys.
Rotating ``secret.key`` makes the stored LLM keys unreadable - they have to be entered again.
"""

from __future__ import annotations

import base64
import binascii
import logging
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

log = logging.getLogger(__name__)

PREFIX = "enc:v1:"
KEY_LABEL = b"tokiwa/llm.config/api-key/v1"
_NONCE_BYTES = 12

# Fields whose stored value could not be opened with the current secret key, for the gateway that is running now
# (set by tokiwa.llm.settings when it builds the gateway; read by the providers for their error message).
_unreadable: frozenset[str] = frozenset()


class KeyUnreadableError(RuntimeError):
    """A stored API key cannot be decrypted with the current ``secret.key``: it has to be entered again."""


def unreadable_message(fields: list[str] | frozenset[str] | set[str]) -> str:
    names = ", ".join(sorted(fields))
    return (
        f"the stored LLM API key ({names}) cannot be read: secret.key (or server.secret_key) differs from the one "
        "it was saved with. Enter the API key again on the LLM settings page (PUT /api/v1/llm/config), or restore "
        "the original secret.key"
    )


def set_unreadable(fields: frozenset[str]) -> None:
    global _unreadable
    _unreadable = frozenset(fields)


def unreadable_fields() -> frozenset[str]:
    return _unreadable


def is_encrypted(value: object) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def _aead() -> AESGCM:
    from tokiwa.auth.security import secret_key

    try:
        secret = secret_key()
    except RuntimeError as exc:  # empty / too short secret.key: same remedy as a changed key
        raise KeyUnreadableError(str(exc)) from None
    okm = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=KEY_LABEL).derive(secret.encode())
    return AESGCM(okm)


def encrypt_secret(field: str, plain: str) -> str:
    """``plain`` -> ``enc:v1:...`` for ``field``. Raises :class:`KeyUnreadableError` if no secret key is usable."""
    nonce = os.urandom(_NONCE_BYTES)
    ct = _aead().encrypt(nonce, plain.encode(), field.encode())
    return PREFIX + base64.urlsafe_b64encode(nonce + ct).decode()


def decrypt_secret(field: str, stored: str) -> str:
    """The plaintext of a stored value (a legacy plaintext value is returned unchanged).

    Raises :class:`KeyUnreadableError` when the value is encrypted but does not open with the current secret key.
    """
    if not is_encrypted(stored):
        return stored
    try:
        blob = base64.urlsafe_b64decode(stored[len(PREFIX) :].encode())
        nonce, ct = blob[:_NONCE_BYTES], blob[_NONCE_BYTES:]
        return _aead().decrypt(nonce, ct, field.encode()).decode()
    except (InvalidTag, binascii.Error, ValueError, UnicodeDecodeError):
        raise KeyUnreadableError(unreadable_message({field})) from None
