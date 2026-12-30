"""``payload_shapes``: SQL conditions without a quote, with blanks in every place they may have."""

from __future__ import annotations

import re

import pytest

from tokiwa.payload_shapes import SHAPES, classify


@pytest.mark.parametrize(
    "text", ["1 or 1=1", "1  AND   2 = 2", "1 or (1=1)", "1 or ( 1=1", "1 and  (  1 = 1 )", "1 or(1=1"]
)
def test_condition_without_a_quote(text: str) -> None:
    assert ("sqli" in classify(text)) is (text != "1 or(1=1")


@pytest.mark.parametrize("name", SHAPES)
def test_no_two_blank_runs_can_share_the_same_blanks(name: str) -> None:
    """One way to read a run of blanks, also around something optional."""
    assert not re.search(r"\\s[+*](?:\\.|[^\\|()\[\]])\?\\s[+*]|\\s[+*]\\s[+*]", SHAPES[name].pattern)
    assert not re.search(r"\\s[+*]\\[()]\?\\s[+*]", SHAPES[name].pattern)
