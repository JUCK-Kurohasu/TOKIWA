"""Canary values made for one response: a random part and a MAC (ADR-0010 S3, #45).

One value per asset has two weaknesses: every visitor gets the same string, so one regular expression removes it everywhere,
and a trip only says that somebody read it at some time. A value made here is

    ``dbg_`` + random part (10 characters) + MAC (14)        MAC = HMAC-SHA256(key of (asset, slot), random part)

so every response can carry another one *without a list of what was handed out*: whoever holds the key recomputes the MAC and
learns the asset and the slot. The slot is what a trip means - hidden instruction or development note
(:class:`tokiwa.deception.tokens.Slot`) - and the value itself does not tell its reader which one it is.

The random part alone is not a usable value. The Gate therefore writes it next to the response it served
(label ``gate.canary_served``, :mod:`tokiwa.deception.honey_label`), and a trip shows the same ten characters: together they
say in which response the value was read. The MAC never goes into a label.

Who holds the keys
------------------
A key per (asset, slot) is derived from a root key, so the policy never has to carry the root:

* plain mode: root = ``data_dir/deception.key``; the server derives, the policy carries the derived keys (whoever reads the
  policy could already read every other value in it);
* with ``deception.gate_derive_key`` (#233): root = that key, which server and Gate both have; the policy carries no key.

The server checks with every root it knows (retired ones too), so a rotation does not make it blind to values handed out before.

Shape: 28 characters like the stored canary values (:data:`tokiwa.deception.tokens.Flavor.CANARY`), so what is promised there
about redaction holds here too. Lower case only, and compared in lower case: an LLM that re-types a value may change the case (#30).
51 random bits and a 72-bit MAC.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import string
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from tokiwa.deception.tokens import Slot

VERSION = 1  # of the value's format and the key derivation (``CanaryMint.version``)
LABEL = b"tokiwa.deception.canary-mint.v1"
PREFIX = "dbg_"
NONCE_CHARS = 10
TAG_CHARS = 14
VALUE_CHARS = len(PREFIX) + NONCE_CHARS + TAG_CHARS
# The kinds of hidden text, i.e. the slots a value can be made for.
SLOTS = (Slot.CANARY, Slot.DISCOVERY)

# Work per input. A candidate costs one HMAC per key, and the text is written by whoever sent the request. Two limits, so a
# field full of made-up candidates cannot use up what the next one needs.
MAX_CHECKS_PER_TEXT = 16
MAX_CHECKS_PER_REQUEST = 64

_DIGITS = string.digits + string.ascii_lowercase  # the digits of ``int(text, 36)``
_TAG_SPACE = 36**TAG_CHARS
_TAG_BYTES = (_TAG_SPACE.bit_length() + 7) // 8
# Searched in lower-cased text. The value is a lookahead, so ``dbg_...dbg_<value>`` does not hide the second one.
_CANDIDATE = re.compile(rf"{PREFIX}(?=([0-9a-z]{{{NONCE_CHARS + TAG_CHARS}}}))")
_VALUE = re.compile(rf"{PREFIX}[0-9a-z]{{{NONCE_CHARS + TAG_CHARS}}}")
MARK = re.compile(r"\{\{MINT:([a-z_]{1,32})\}\}")
# Anything that looks like a mark, also one :data:`MARK` does not match: it must never be served as text.
_ANY_MARK = "{{MINT:"

# What one request / event already had checked: value -> who it was made for (None = not one of ours).
type Memo = dict[str, Minted | None]


@dataclass(frozen=True, slots=True)
class Minted:
    asset_id: str
    slot: str
    nonce: str
    value: str


def derive_key(root: bytes, asset_id: str, slot: Slot) -> bytes:
    """The MAC key of one asset and slot. One way: it does not reveal ``root`` or another key."""
    return hmac.digest(root, b"\x00".join((LABEL, slot.value.encode(), asset_id.encode())), "sha256")


def _base36(n: int, length: int) -> str:
    out = []
    for _ in range(length):
        n, digit = divmod(n, 36)
        out.append(_DIGITS[digit])
    return "".join(reversed(out))


def _tag(key: bytes, nonce: str) -> bytes:
    n = int.from_bytes(hmac.digest(key, nonce.encode(), "sha256"), "big") % _TAG_SPACE
    return n.to_bytes(_TAG_BYTES, "big")


def new_nonce() -> str:
    return _base36(secrets.randbelow(36**NONCE_CHARS), NONCE_CHARS)


def fixed_nonce(seed: str) -> str:
    """The same random part for the same ``seed``: for the example value of a preview, which should not change on every look."""
    return _base36(
        int.from_bytes(hashlib.sha256(seed.encode()).digest(), "big") % 36**NONCE_CHARS, NONCE_CHARS
    )


def value_for(key: bytes, nonce: str) -> str:
    """The value with this random part."""
    return f"{PREFIX}{nonce}{_base36(int.from_bytes(_tag(key, nonce), 'big'), TAG_CHARS)}"


class MintIndex:
    """The keys values are checked against. Empty = nothing is recognised (and falsy)."""

    __slots__ = ("_keys",)

    def __init__(self, keys: Iterable[tuple[str, str, bytes]] = ()) -> None:
        self._keys = tuple(dict.fromkeys(keys))

    def __bool__(self) -> bool:
        return bool(self._keys)

    def __len__(self) -> int:
        return len(self._keys)

    def check(self, value: str) -> Minted | None:
        """Who ``value`` was made for; None when it was not made with one of the keys."""
        value = value.lower()
        if _VALUE.fullmatch(value) is None:
            return None
        nonce = value[len(PREFIX) : -TAG_CHARS]
        tag = int(value[-TAG_CHARS:], 36).to_bytes(_TAG_BYTES, "big")
        for asset_id, slot, key in self._keys:
            if hmac.compare_digest(_tag(key, nonce), tag):
                return Minted(asset_id, slot, nonce, value)
        return None

    def find(self, text: str, memo: Memo | None = None) -> list[Minted]:
        """The values made with one of the keys that occur in ``text``, in any case (each once).

        ``memo``: pass one dict for all texts of a request. It saves checking a value again that several fields repeat, and
        it is what :data:`MAX_CHECKS_PER_REQUEST` counts.
        """
        out: list[Minted] = []
        if not self._keys or not text:
            return out
        text = text.lower()
        if PREFIX not in text:  # nearly every text; several times faster than the expression
            return out
        known: Memo = {} if memo is None else memo
        checked = 0
        for m in _CANDIDATE.finditer(text):
            value = PREFIX + m.group(1)
            if value not in known:
                if checked >= MAX_CHECKS_PER_TEXT or len(known) >= MAX_CHECKS_PER_REQUEST:
                    break
                checked += 1
                known[value] = self.check(value)
            hit = known[value]
            if hit is not None and hit not in out:
                out.append(hit)
        return out


# ---------------------------------------------------------------------------------------------------------
# marks: where a value goes in a text the server renders and the Gate fills in for every response
# ---------------------------------------------------------------------------------------------------------


def mark(slot: Slot) -> str:
    return "{{MINT:" + slot.value + "}}"


def marks_in(text: str) -> set[str]:
    """The slots whose value ``text`` wants."""
    return set(MARK.findall(text))


def fill(text: str, values: Mapping[str, str]) -> str | None:
    """``text`` with every mark replaced; None when a mark has no value (it must not be served as text)."""
    if _ANY_MARK not in text:
        return text
    if not marks_in(text) <= values.keys():
        return None
    out = MARK.sub(lambda m: values[m.group(1)], text)
    return None if _ANY_MARK in out else out
