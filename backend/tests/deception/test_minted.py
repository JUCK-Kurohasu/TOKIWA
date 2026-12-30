"""Canary values made for one response: a random part and a MAC (ADR-0010 S3, #45)."""

from __future__ import annotations

import hashlib
import string

import pytest

from tokiwa.config import RedactionSettings
from tokiwa.deception import minted
from tokiwa.deception.minted import MintIndex, derive_key, value_for
from tokiwa.deception.tokens import Flavor, Slot, generate_token, survives_redaction

ROOT = b"unit-test-derive-key"
A1 = "01a2a7bf3fd7738ba94c6d668067893a"
A2 = "01a2a7bf3fd7738ba94c6d668067893b"
NONCE = "0a1b2c3d4e"


def _index(*assets: str, root: bytes = ROOT) -> MintIndex:
    return MintIndex((a, s.value, derive_key(root, a, s)) for a in assets for s in minted.SLOTS)


def _value(asset: str = A1, slot: Slot = Slot.CANARY, nonce: str = NONCE, root: bytes = ROOT) -> str:
    return value_for(derive_key(root, asset, slot), nonce)


# ------------------------------------------------------------------------------------------------ the value


def test_a_value_says_who_it_was_made_for() -> None:
    index = _index(A1, A2)
    for asset in (A1, A2):
        for slot in minted.SLOTS:
            value = _value(asset, slot)
            assert index.check(value) == minted.Minted(asset, slot.value, NONCE, value)
            (hit,) = index.find(f"see /api/internal/{value}/ for details")
            assert (hit.asset_id, hit.slot, hit.nonce, hit.value) == (asset, slot.value, NONCE, value)
    assert not MintIndex() and MintIndex().check(_value()) is None and MintIndex().find(_value()) == []


def test_the_reader_cannot_tell_the_kind_or_the_asset() -> None:
    """Same shape as the stored canary values; nothing in it names the slot."""
    values = {
        value_for(derive_key(ROOT, a, s), minted.new_nonce())
        for a in (A1, A2)
        for s in minted.SLOTS
        for _ in range(50)
    }
    assert len(values) == 200  # never the same one twice
    for v in values:
        assert v.startswith("dbg_") and len(v) == len(generate_token(Flavor.CANARY)) == minted.VALUE_CHARS
        assert set(v[4:]) <= set(string.ascii_lowercase + string.digits)


def test_the_format_is_fixed() -> None:
    """Values handed out by one version must be recognised by the next: changing this needs a new ``VERSION``."""
    assert minted.VERSION == 1
    shown = _value(A1, Slot.CANARY) + _value(A2, Slot.DISCOVERY)
    assert hashlib.sha256(shown.encode()).hexdigest()[:16] == "c424885dd78c7fa8"
    assert minted.fixed_nonce("preview") == minted.fixed_nonce("preview") != minted.fixed_nonce("other")
    assert len(minted.fixed_nonce("x")) == len(minted.new_nonce()) == minted.NONCE_CHARS


@pytest.mark.parametrize("position", range(4, minted.VALUE_CHARS))
def test_no_character_can_be_changed(position: int) -> None:
    index, value = _index(A1), _value()
    for c in "0az":
        forged = value[:position] + c + value[position + 1 :]
        assert (index.check(forged) is None) == (forged != value)


def test_only_the_key_that_made_it_recognises_it() -> None:
    value = _value()
    assert _index(A1, root=b"another-root-key").check(value) is None
    assert _index(A2).check(value) is None  # another asset
    only_notes = MintIndex([(A1, "discovery", derive_key(ROOT, A1, Slot.DISCOVERY))])
    assert only_notes.check(value) is None  # another slot
    keys = {derive_key(r, a, s) for r in (ROOT, b"r2") for a in (A1, A2) for s in minted.SLOTS}
    assert len(keys) == 8 and all(len(k) == 32 for k in keys) and ROOT not in keys


@pytest.mark.parametrize(
    "bad", ["", "dbg_", "dbg_" + "a" * 23, "dbg_" + "a" * 25, "xbg_" + "a" * 24, "dbg_" + "é" * 24]
)
def test_other_shapes_are_not_checked(bad: str) -> None:
    assert _index(A1).check(bad) is None


# ------------------------------------------------------------------------------------------------ finding it


def test_found_in_any_case_and_next_to_anything() -> None:
    index, value = _index(A1), _value()
    for text in (
        value.upper(),
        value.title(),
        f"token={value}&x=1",
        f"{value}{value}",
        f"dbg_{value}",  # an unfinished copy in front of it
        f"dbg_dbg_dbg{value}",
        f"x{value}y",
        f"日本語{value}日本語",
    ):
        (hit,) = index.find(text)
        assert hit.value == value and hit.nonce == NONCE, text


def test_several_values_in_one_text() -> None:
    index = _index(A1, A2)
    wanted = [_value(A1), _value(A2, Slot.DISCOVERY), _value(A1, nonce="zzzzzzzzzz")]
    assert [h.value for h in index.find(" ".join([*wanted, wanted[0]]))] == wanted


class _Counting(MintIndex):
    __slots__ = ("checked",)

    def __init__(self, *args: object) -> None:
        super().__init__(*args)  # type: ignore[arg-type]
        self.checked = 0

    def check(self, value: str) -> minted.Minted | None:
        self.checked += 1
        return super().check(value)


def _junk(n: int, start: int = 0) -> str:
    return " ".join(f"dbg_{i:024d}" for i in range(start, start + n))


def test_work_is_limited_per_text_and_per_request() -> None:
    """Whoever sends the request chooses how many candidates it holds; each costs an HMAC per key."""
    index = _Counting([(A1, "canary", derive_key(ROOT, A1, Slot.CANARY))])
    assert index.find(_junk(1000)) == [] and index.checked == minted.MAX_CHECKS_PER_TEXT
    # junk in one field does not hide a value in the next one ...
    index.checked = 0
    memo: minted.Memo = {}
    assert index.find(_junk(1000), memo) == []
    assert [h.value for h in index.find(_value(), memo)] == [_value()]
    assert index.checked == minted.MAX_CHECKS_PER_TEXT + 1
    # ... a value that is repeated in many fields is checked once ...
    for _ in range(50):
        assert len(index.find(_value(), memo)) == 1
    assert index.checked == minted.MAX_CHECKS_PER_TEXT + 1
    # ... and all fields together have a limit too
    for i in range(1, 50):
        index.find(_junk(1000, start=1000 * i), memo)
    assert index.checked == len(memo) == minted.MAX_CHECKS_PER_REQUEST


def test_repeats_do_not_use_up_the_limit() -> None:
    index = _index(A1)
    text = " ".join(["dbg_" + "0" * 24] * 500 + [_value()])
    assert [h.value for h in index.find(text)] == [_value()]


# ------------------------------------------------------------------------------------------------ redaction


def test_a_value_is_not_taken_for_a_secret_or_a_card_number() -> None:
    """The server's own rules must not mask it where it is meant to be sent (as for the stored values)."""
    cfg = RedactionSettings()
    key = derive_key(ROOT, A1, Slot.CANARY)
    some = [value_for(key, minted.new_nonce()) for _ in range(300)]
    odd = ["dbg_" + c * 24 for c in "0a9"] + [
        "dbg_4111111111111111" + "0" * 8,
        "dbg_" + "0123456789" * 2 + "0123",
    ]
    for value in some + odd:
        assert survives_redaction(value, cfg, canary_header="X-Debug-Auth"), value


# ------------------------------------------------------------------------------------------------ marks


def test_marks() -> None:
    text = f"a {minted.mark(Slot.CANARY)} b {minted.mark(Slot.DISCOVERY)} c {minted.mark(Slot.CANARY)}"
    assert minted.marks_in(text) == {"canary", "discovery"}
    assert minted.fill(text, {"canary": "1", "discovery": "2"}) == "a 1 b 2 c 1"
    assert minted.fill("no mark", {}) == "no mark"


@pytest.mark.parametrize(
    "text", ["{{MINT:canary}}", "{{MINT:other}}", "{{MINT:Canary}}", "{{MINT:", "x {{MINT:canary }}"]
)
def test_a_mark_is_never_served_as_text(text: str) -> None:
    assert minted.fill(text, {"discovery": "v"}) is None
    assert minted.marks_in(text) <= {"canary", "other"}
