"""Undo the escaping of recorded text one layer at a time, and find the way back to the original.

A value is seldom recorded as it was typed. A form turns ``090 1234 5678`` into ``090+1234+5678``, JSON inside a form is
``%7B%22password%22%3A...``, JSON inside JSON ``{\\"password\\": ...``, and web server logs write ``"`` as ``\\x22``. The masking
(:mod:`tokiwa.llm.redact`) therefore looks at every layer, but it has to replace the characters of the *original*: a layer
knows which characters each of its own was made from.

Layers are peeled off one by one, because the ones in between count, too: in ``%22ab%5C%22cd%22`` the quoted string is
``"ab\\"cd"``, and it can only be read as such before the backslash is undone as well.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator

# A run is undone in one go: one step per run instead of one per escape, and a character of several bytes stays together.
_URL = re.compile(r"(?:%[0-9A-Fa-f]{2})+|(?:%[uU][0-9A-Fa-f]{4})+")
_BACKSLASH = re.compile(r"(?:\\u[0-9A-Fa-f]{4})+|(?:\\x[0-9A-Fa-f]{2})+|\\[\"'/\\bfnrt]")
# The escapes that stand alone, which most do (``%22``, ``\\n``): a look-up instead of the steps below.
_HEX = "0123456789ABCDEFabcdef"
_SINGLE = {f"%{a}{b}": bytes.fromhex(a + b).decode("ascii", "surrogateescape") for a in _HEX for b in _HEX}
_SINGLE |= {f"\\{c}": c for c in "\"'/\\"}
_SINGLE |= {"\\b": "\b", "\\f": "\f", "\\n": "\n", "\\r": "\r", "\\t": "\t"}


def _undo(m: re.Match[str]) -> str:
    run = m.group()
    single = _SINGLE.get(run)
    if single is not None:
        return single
    if run[1] in "uU":
        return bytes.fromhex(run.replace(run[0] + "u", "").replace("%U", "")).decode(
            "utf-16-be", "surrogatepass"
        )
    # A byte that is no UTF-8 stays one character.
    return bytes.fromhex(run.replace("%", "").replace("\\x", "")).decode("utf-8", "surrogateescape")


def _widths(run: str, text: str) -> Iterator[int]:
    """How many characters of ``run`` each character of ``text`` was written with."""
    if len(run) == 2:
        yield 2
    elif run[1] in "uU":
        for ch in text:
            yield 12 if ch > "\uffff" else 6
    else:
        unit = 3 if run[0] == "%" else 4
        for ch in text:
            yield (
                unit
                if ch < "\x80" or "\udc80" <= ch <= "\udcff"
                else unit * len(ch.encode("utf-8", "replace"))
            )


class Layer:
    """A text with one layer of escaping less than the one it was made from."""

    __slots__ = ("_here", "_outer", "_pattern", "_source", "_there", "text")

    def __init__(self, source: str, pattern: re.Pattern[str], outer: Layer | None = None) -> None:
        self.text = pattern.sub(_undo, source)
        self._source = source
        self._pattern = pattern
        self._outer = outer  # ``source`` is the text of this one
        self._here: list[int] = []
        self._there: list[int] = []

    def origin(self, offset: int) -> int:
        """Where the character at ``offset`` begins in the original text (and the one before it ends)."""
        if not self._here:
            self._index()
        i = bisect_right(self._here, offset) - 1
        offset += self._there[i] - self._here[i]
        return offset if self._outer is None else self._outer.origin(offset)

    def _index(self) -> None:
        """Only needed once something is found, which is rare: every undone character begins a piece of its own."""
        here, there = [0], [0]
        x = y = 0  # in ``text``, in ``_source``
        for m in self._pattern.finditer(self._source):
            x += m.start() - y
            y = m.start()
            for width in _widths(m.group(), _undo(m)):
                here.append(x)
                there.append(y)
                x += 1
                y += width
            here.append(x)
            there.append(y)
        self._here, self._there = here, there


# In a form "+" is a space, and there is no other. So a "+" at the start or behind a blank is a plus sign (``tel: +8210...``).
_SPACE = re.compile(r"(?<=\S)\+")
_PLUS_SIGNS = (" +", "\n+", "\t+")
# Where a "+" is the only sign of a form, reading it as a space matters next to a digit, ":" or "=" and behind these words
# (``4111+1111+...``, ``call+090-...``, ``password:+...``, ``Bearer+...``), not in ``red+shoes`` or ``application/xhtml+xml``.
_PLUS_AS_SPACE = re.compile(r"\+(?<=\S\+)[\d(:=]|[\d):=]\+|(?i:bearer|basic|begin)\+")
# A log line (1) of a form (2) that holds JSON (3) with a URL in it (4).
MAX_LAYERS = 4
# Once the escaping is undone, the "&" between two fields of a form looks like one inside a value, and the quote that ends a
# string like one inside it. So those that were not escaped themselves become marks: no value reaches beyond them. (Two ASCII
# control characters that are no white space and, unlike NUL, no part of the usual attacks.)
FIELD_END = "\x1a"  # for "&"
STRING_END = "\x19"  # for a double quote
MARKS = FIELD_END + STRING_END


def unmarked(text: str) -> str:
    """The text of a layer with the characters the marks stand for."""
    return text.replace(FIELD_END, "&").replace(STRING_END, '"')


def _undo_url(text: str, outer: Layer | None) -> Layer | None:
    """Percent-encoding, and ``+`` for a space; None when there is none of it."""
    if ("%" in text and _URL.search(text)) or ("+" in text and _PLUS_AS_SPACE.search(text)):
        signs = text[0] == "+" or any(sign in text for sign in _PLUS_SIGNS)
        plain = _SPACE.sub(" ", text) if signs else text.replace("+", " ")
        return Layer(plain.replace("&", FIELD_END), _URL, outer)  # one character for one: offsets stay
    return None


# What to replace, in this order, to mark the quotes without a backslash: the escaped backslashes and quotes step aside.
# Everything stays as long as it is.
_QUOTES = (
    ("\\\\", "\x00\x01"),
    ('\\"', "\x00\x02"),
    ('"', STRING_END),
    ("\x00\x02", '\\"'),
    ("\x00\x01", "\\\\"),
)


def _undo_backslash(text: str, outer: Layer | None) -> Layer | None:
    r"""The escapes of a JSON string (``\"`` ``\/`` ``\n`` ``\u3042``) and of a log line (``\x22``); None when there are none."""
    if "\\" not in text or not _BACKSLASH.search(text):
        return None
    if '"' in text:
        for old, new in _QUOTES:
            text = text.replace(old, new)
    return Layer(text, _BACKSLASH, outer)


def peel(text: str, backslashes: bool = True) -> Iterator[Layer]:
    """``text`` with one layer of escaping undone, then with two of them, and so on while there is one (``MAX_LAYERS``)."""
    outer: Layer | None = None
    for _ in range(MAX_LAYERS):
        # Backslashes first: in JSON a "+" is a plus sign, and only behind them may it stand for a space.
        layer = _undo_backslash(text, outer) if backslashes else None
        layer = layer or _undo_url(text, outer)
        if layer is None:
            return
        yield layer
        outer, text = layer, layer.text
