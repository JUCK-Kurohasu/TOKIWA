"""Undoing the escaping of recorded text layer by layer, and the way back to the original (tokiwa.llm.unescape)."""

from __future__ import annotations

import random

import pytest
from redact_helpers import NESTED, RECORDED_AS

from tokiwa.llm.unescape import FIELD_END, MAX_LAYERS, STRING_END, peel, unmarked


def _layers(text: str, backslashes: bool = True) -> list[str]:
    """The marks as something one can see: ``|`` ends a field of a form, ``^`` begins or ends a string."""
    layers = [layer.text for layer in peel(text, backslashes)]
    return [layer.replace(FIELD_END, "|").replace(STRING_END, "^") for layer in layers]


@pytest.mark.parametrize(
    ("text", "layers"),
    [
        ("", []),
        ("plain text, 100% sure: 1 + 1", []),
        ("a%20b", ["a b"]),
        ("%E6%9D%B1%e4%ba%ac", ["東京"]),
        ("%u6771%U4EAC%uD83D%uDE00", ["東京😀"]),
        ("%C3%28", ["\udcc3("]),  # no UTF-8: a byte stays one character
        ("100%+%zz%4", []),
        ("%2541", ["%41", "A"]),
        ('{"a":"\\u6771\\"\\/\\n"}', ['{^a^:^東"/\n^}']),
        ("\\x22\\xE6\\x9D\\xB1\\x22", ['"東"']),
        ("\\\\n", ["\\n", "\n"]),
        ("C:\\dir \\q \\", []),
        ("%5C%22", ['\\"', '"']),
    ],
)
def test_layers(text: str, layers: list[str]) -> None:
    assert _layers(text) == layers


@pytest.mark.parametrize(
    ("text", "layers"),
    [
        ("a+b%21", ["a b!"]),
        ("tel=090+1234", ["tel=090 1234"]),  # no "%" in the whole text, but a number
        ("p=password:+x", ["p=password: x"]),
        ("h=Bearer+abc", ["h=Bearer abc"]),
        # Where it makes no difference to any rule the text is left as it is, which most queries are.
        ("q=red+shoes", []),
        ("application/xhtml+xml", []),
        # A form never has a "+" at its start or behind a blank: this one is a plus sign.
        ("+81+90", ["+81 90"]),
        ("tel: +81+90%21", ["tel: +81 90!"]),
        ("a\n+1+2", ["a\n+1 2"]),
        # In JSON it is a plus sign, unless the string holds a form.
        ('{"a":"1+1\\n"}', ["{^a^:^1+1\n^}", "{^a^:^1 1\n^}"]),
    ],
)
def test_a_plus_sign_is_a_space_in_a_form(text: str, layers: list[str]) -> None:
    assert _layers(text) == layers


def test_the_ends_of_fields_and_strings_are_marked() -> None:
    """An ``&`` or a quote that was not escaped ends something, one that was is part of a value."""
    assert _layers("a=%26&b=1") == ["a=&|b=1"]
    assert _layers("a=1&b=2") == []
    assert _layers('{"a":"\\"","b":"\\\\"}') == ['{^a^:^"^,^b^:^\\^}']
    assert _layers('["\\\\\\"", "\\\\\\\\"]') == ['[^\\"^, ^\\\\^]', '[^"^, ^\\^]']
    assert _layers('"%22+1"') == ['"" 1"']  # percent-encoding knows no strings
    (layer,) = peel('a="\\"b"&c=1')
    assert unmarked(layer.text) == 'a=""b"&c=1'


def test_only_so_many_layers() -> None:
    assert _layers("%" + "25" * 10 + "41") == ["%" + "25" * (10 - n) + "41" for n in range(1, MAX_LAYERS + 1)]


def test_backslashes_can_be_left_alone() -> None:
    assert _layers("a\\n%5Cn") == ["a\n%5Cn", "a\n\\n", "a\n\n"]
    assert _layers("a\\n%5Cn", backslashes=False) == ["a\\n\\n"]


@pytest.mark.parametrize("how", [*RECORDED_AS, *NESTED])
def test_every_character_is_found_in_the_original(how: str) -> None:
    """Whatever is replaced in a layer has to be replaced in the original, not one character more or less."""
    rec = {**RECORDED_AS, **NESTED}[how]
    rng = random.Random(how)
    seen = 0
    for _ in range(150):
        # the quote at the start is escaped by all of them: there is a layer to look at
        typed = '"' + "".join(rng.choices("aZ09 %&=+:,.'\"\\/\n\r\t\b{}é東😀", k=rng.randint(0, 12)))
        recorded = rec(typed)
        for layer in peel(recorded):
            if unmarked(layer.text) == typed:
                seen += 1
                places = [layer.origin(i) for i in range(len(typed) + 1)]
                assert places == [len(rec(typed[:i])) for i in range(len(typed) + 1)], recorded
                break
    assert seen > 100 or how in ("as typed", "encodeURI")


def test_characters_of_broken_text_are_found_too() -> None:
    (layer,) = peel("%C3%28x%F0%9F%98%80%FFy")
    assert layer.text == "\udcc3(x😀\udcffy"
    assert [layer.origin(i) for i in range(7)] == [0, 3, 6, 7, 19, 22, 23]
    (layer,) = peel("\\ud83dx\\ud83d\\ude00")
    assert layer.text == "\ud83dx😀"
    assert [layer.origin(i) for i in range(4)] == [0, 6, 7, 19]
