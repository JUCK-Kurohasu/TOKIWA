"""Request fields the Gate stores without their value (ADR-0011 decision 2, audit #156).

An operator names the fields of the protected application that hold personal data
(``gate.capture_omit_fields``: ``["name", "tel", "address"]``). The value of such a field never leaves the Gate: the event
keeps the name and the *shape* of the value (a length bucket and the kinds of characters), so an analyst still sees that
the field was sent, and nothing more. The request itself is forwarded unchanged.

Two rules decide the details:

* **An attack-shaped value stays** (ADR-0007 B, ADR-0011 decision 2). Every web detector runs on the server and reads
  what is stored, so a field that is always blank would be the place to put a payload. The shared classifier
  (:mod:`tokiwa.payload_shapes`) decides. What it does not recognise in a named field is a blind spot the operator
  accepts by naming the field; this is why the list is empty by default. For the same reason only *values* go: the
  structure below a named JSON field, its keys (``$ne``, ``__proto__``) and the extension of an uploaded file stay.
* **When the position is unknown, leave it out.** The capture keeps the first and the last bytes of a body, so a value is
  often cut. The scanners therefore read incomplete text (``json.loads`` does not), and for a long body a
  :class:`GapScan` follows the bytes in between, which are stored nowhere, to know which field the tail starts in. Where
  that cannot be known (JSON beyond :data:`MAX_FOLLOW_BYTES`, UTF-16, JSON pasted into a form without encoding it), the
  tail is left out as a whole.

Read as fields: ``name=value`` pairs (query, form body, URLs in header values such as ``Referer``, attributes of markup),
JSON keys and multipart parts; also a document *inside* a value (``data=%7B%22name%22...``, JSON in a JSON string), up to
:data:`MAX_NESTING` encodings deep; a document deeper than that is left out as a whole. What a text is, is read off its
content rather than off the content type (JSON is often posted as a form).
Not read: values in the path, the text of XML elements, CSV, arguments written inline in a GraphQL query, and lists of pairs
whose names are values themselves (``{"name": "tel", "value": "090..."}``; name ``value`` to cover those). TOKIWA's other
sensors (access logs, the agent) do not use this setting.

All input is chosen by the client, so every step is bounded: see the ``MAX_*`` constants (docs/gate.md section 7 has the
measured cost).
"""

from __future__ import annotations

import copy
import json
import logging
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from functools import lru_cache
from typing import NamedTuple, Protocol
from urllib.parse import quote, unquote, unquote_to_bytes

from tokiwa import payload_shapes
from tokiwa.aidetect.prompt_injection import analyze_prompt
from tokiwa.config import WebDetectionSettings
from tokiwa.detect import web_common

log = logging.getLogger(__name__)

MAX_NESTING = 3  # encodings undone to look inside a value: percent-encoding, JSON in a JSON string
MAX_NAME_BYTES = 512  # a longer name is not a field name
# How much of the string / pair / part the tail starts in is remembered while a body is followed.
CONTEXT_BYTES = 4096
# Following JSON costs a Python step per token, so it ends here (docs/gate.md has the measured cost). Beyond it the
# position is unknown and the tail is left out; its attack classes are still reported (gate.hidden_signals).
MAX_FOLLOW_BYTES = 256 * 1024
MAX_FOLLOW_DEPTH = 512
# The same for a body of pairs: entities and line breaks looked at to find where the last pair begins.
MAX_FOLLOW_STEPS = 20_000
# Values of one event that get a marker with their shape; the ones behind them get ``*``. ``[1,1,1,...]`` would grow to 14
# times its size otherwise, and everything behind this step (masking above all) would have to read that.
MAX_SHAPES = 64
# Pairs read in one value (the query, a header, the head or the tail of a body); what is behind them is left out as a
# whole. No less than the characters of a value an event shows (gate.capture_field_chars), so padding hides nothing of
# those. Per value, not per event: a padded header must not cost the query.
MAX_STEPS = 8192


# Looking for a prompt injection costs 1 ms per 1000 characters, so it ends after this many characters of one event.
MIN_PROMPT_CHARS = 12
MAX_PROMPT_CHARS = 16 * 1024


class Hits(Counter[str]):
    """How many values of one event were omitted, by the configured name they fall under."""

    def __init__(self) -> None:
        super().__init__()
        self.steps = 0  # of MAX_STEPS, for the current value
        self.where = ""  # the value being read: "query", "body", "header:<name>"
        self.signals: dict[
            str, set[str]
        ] = {}  # by ``where``: attack classes for the label gate.hidden_signals
        self.prompt_chars = 0

    def left_out(self, field: str, text: str) -> None:
        """Count a value, and report by class only that it reads like a prompt injection.

        ``message`` is the field of a chat API that holds personal data, and the one that is attacked. The patterns also
        match ordinary messages, so the text does not stay (as with a hostile JWT, ADR-0007 C); the server counts the class
        only on the paths of an LLM application (``detection.llm_app_paths``).
        """
        self[field] += 1
        if len(text) >= MIN_PROMPT_CHARS and self.prompt_chars < MAX_PROMPT_CHARS:
            self.prompt_chars += len(text)
            if analyze_prompt(text).detected:
                self.signals.setdefault(self.where, set()).add(payload_shapes.PROMPT_INJECTION)


_QUOTE, _COMMA, _COLON = b'",:'


# ------------------------------------------------------------------------------------------- names and values

# ``user[address][city]``, ``user.name``, ``form1:tel``, ``ctl00$txtTel``: every part counts as a name, so naming ``address``
# also covers what lies below it.
_NAME_PARTS = re.compile(r"[\[\].$:/]+")
_NAME_IGNORED = dict.fromkeys(map(ord, "_- \t\r\n\x00"))


def normalize_name(name: str) -> str:
    """``first_name``, ``firstName``, ``First-Name`` and full-width spellings are one name."""
    return unicodedata.normalize("NFKC", name).casefold().translate(_NAME_IGNORED)


def _spellings(raw: bytes) -> Iterator[str]:
    """The text of a field name; forms of older Japanese pages are sent in the encoding of the page."""
    try:
        yield raw.decode("utf-8")
    except UnicodeDecodeError:
        yield raw.decode("cp932", "replace")
        yield raw.decode("euc_jp", "replace")


# A bucket, not the length: ``male`` / ``female`` or ``true`` / ``false`` could be told apart by their length.
_SIZES = (8, 16, 32, 64, 128, 256, 1024)
_KINDS = (
    ("digit", re.compile(r"\d")),
    ("latin", re.compile(r"[A-Za-z]")),
    ("other", re.compile(r"[^\W\d_A-Za-z]")),  # letters outside A-Z: kana, kanji, accented ...
    ("space", re.compile(r"\s")),
    ("symbol", re.compile(r"[^\w\s]|_")),
)


def shape(text: str) -> str:
    """``[REDACTED:field:le16:digit-symbol]``: what an event keeps of an omitted value.

    No blank, quote, ``&``, ``;`` or ``=`` in it: the marker is one value in a query, a form and a JSON string alike.
    """
    size = next((f"le{limit}" for limit in _SIZES if len(text) <= limit), f"gt{_SIZES[-1]}")
    kinds = "-".join(name for name, pattern in _KINDS if pattern.search(text)) or "empty"
    return f"[REDACTED:field:{size}:{kinds}]"


def _attack_shaped(raw: bytes, text: str) -> bool:
    """The classifier on the views the server's detectors have of a value.

    They undo more than the two rounds of percent-encoding it knows (``%2525252e``, ``%c0%af``, ``&#x3c;``, ``\\u003c``,
    full-width letters, SQL comments as blanks). A value only they can read would be left out here and seen by nobody.
    ``raw`` counts beside ``text``: bytes that are not UTF-8 are lost in the latter.
    """
    views = [text]
    for decoded in (web_common.decode(raw.decode("utf-8", "replace"), plus=True), web_common.decode(text)):
        full = unicodedata.normalize("NFKC", decoded)
        views += [full, web_common.strip_sql_comments(full)]
    return any(payload_shapes.classify(view) for view in dict.fromkeys(views))


def _omitted(raw: bytes, text: str, brief: bool = False) -> bytes | None:
    """The replacement for the value of a named field; None when it stays: it is empty, or it is attack-shaped."""
    if not text.strip(" \t\r\n\x00") or _attack_shaped(raw, text):
        return None
    return b"*" if brief else shape(text).encode()


# What ``web.dangerous_upload`` reads off a file name must stay readable for it (tests/gate/test_gate_minimise.py keeps the
# two in step).
_SCRIPT_EXTENSIONS = "|".join(
    sorted(re.escape(e.lower()) for e in WebDetectionSettings().upload_dangerous_extensions)
)
_SUSPECT_FILENAME = re.compile(
    r"[/\\\x00-\x1f;:]|\.\.|[. ]$|^\.|^(?:web\.config|php\.ini)$|\.(?:" + _SCRIPT_EXTENSIONS + r")(?=$|[. ])",
    re.IGNORECASE,
)
_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,8}$")


def _omitted_filename(raw: bytes, cut: bool) -> bytes | None:
    """A file name without its stem (``[REDACTED:...].pdf``); None when it stays (a script, a path, an odd spelling).

    ``cut``: the capture ends inside the name, so its end says nothing (``Yamada.`` is not a trailing dot trick).
    """
    text = unquote(raw.decode("utf-8", "replace"))
    extension = None if cut else _EXTENSION.search(text)
    stem = text[: extension.start()] if extension else text
    if not stem or _attack_shaped(raw, text) or (not cut and _SUSPECT_FILENAME.search(text)):
        return None
    return (shape(stem) + (extension.group(0) if extension else "")).encode()


_JSON_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S)
_JSON_CONTROL = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def json_unescape(raw: bytes) -> str:
    """The text of a raw JSON string (without its quotes); also of one that was cut in the middle of an escape."""
    text = raw.decode("utf-8", "replace")
    if "\\" not in text:
        return text
    text = _JSON_ESCAPE.sub(
        lambda m: chr(int(m.group(1), 16)) if m.group(1) else _JSON_CONTROL.get(m.group(2), m.group(2)), text
    )
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")  # joins surrogate pairs


def _escaped(text: bytes) -> bytes:
    """``text`` as the content of a JSON string."""
    return json.dumps(text.decode("utf-8", "replace"), ensure_ascii=False)[1:-1].encode("utf-8", "replace")


# ----------------------------------------------------------------------------------------------------- edits


class _Edit(NamedTuple):
    start: int
    end: int
    value: bytes
    # The value of an unnamed field, rewritten because a document inside it has a named one.
    embedded: bool = False


def _omit(edits: list[_Edit], hits: Hits, field: str, start: int, raw: bytes, text: str) -> None:
    """Replace ``raw``, which begins at ``start`` and is a value of the named ``field`` (``text``: decoded)."""
    value = _omitted(raw, text, brief=hits.total() >= MAX_SHAPES)
    if value is not None:
        edits.append(_Edit(start, start + len(raw), value))
        hits.left_out(field, text)


def _apply(data: bytes, edits: list[_Edit], skip: int = 0) -> bytes:
    """``data[skip:]`` with the edits made. ``skip``: a context put in front of a tail to scan it, which is not output."""
    if not edits:
        return data[skip:]
    out: list[bytes] = []
    pos = skip
    for e in edits:
        if e.end <= skip:
            continue
        value = e.value
        if e.start < skip and e.embedded:
            # Rewritten as a whole, but only its end lies in the tail: leave that end out instead of repeating the rest.
            value = shape(data[skip : e.end].decode("utf-8", "replace")).encode()
        out.append(data[pos : max(pos, e.start)])
        out.append(value)
        pos = e.end
    out.append(data[pos:])
    return b"".join(out)


# ---------------------------------------------------------------------------------------------------- formats

_JSON_START = re.compile(
    rb'(?:\xef\xbb\xbf)?[\s\x00]*(?:\{[\s\x00]*(?:["}]|\Z)|\[[\s\x00]*(?:[\[{"\]0-9-]|true|false|null|\Z))'
)
# ``{"key":``, to find a document behind a short prefix (Socket.IO: ``42["message",{"name":"..."}]``).
_JSON_MEMBER = re.compile(rb'\{[\s\x00]*"[^"\\]*+(?:\\.[^"\\]*+)*+"[\s\x00]*:', re.S)
_JSON_TOKEN = re.compile(rb'["{}\[\],:]|[^\s\x00"{}\[\],:]+')
_JSON_MARK = re.compile(rb'["{}\[\],:]')  # enough to follow a text
# Up to the closing quote, the end of the data, or a backslash whose second half is in the next chunk.
_JSON_STRING = re.compile(rb'[^"\\]*+(?:\\.[^"\\]*+)*+', re.S)
_JSON_COLON = re.compile(rb"[\s\x00]*:")
# Keys kept below a named field: names of the application and operators, not data used as a key ({"Yamada Taro": 1}).
_PLAIN_KEY = re.compile(r"[$@A-Za-z_][\w$.\-]{0,63}", re.ASCII)

# ``&``, or a line break in front of another pair (a form sent as text/plain).
_PAIR_END = re.compile(rb"&|\r?\n(?=[^\s=&]{1,64}=)")
_PAIR_EDGE = 80  # longest text _PAIR_END looks at
_PAIRS_START = re.compile(rb"[^\s=&]{1,256}=")
_NAME_EDGE = re.compile(rb"""[?;,\s"'(){}<>#]""")  # https://host/path?name / a;name / <a name
# A value in quotes. A ``&`` ends the pair even there, except as ``&amp;`` in an attribute. The text may be cut inside the
# quotes (and inside such an entity).
_QUOTES = re.compile(
    rb"""\s*(?:"((?:[^"&]|&\#?\w{1,10};|&[\#%\w]{0,10}\Z)*+)(?:"|\Z)|'((?:[^'&]|&\#?\w{1,10};|&[\#%\w]{0,10}\Z)*+)(?:'|\Z))"""
)
# The value ends with its quotes only where another attribute, the end of the tag, the pair or the text follows:
# ``name="Taro" Yamada`` is one value.
_AFTER_QUOTES = re.compile(rb"""\s*(?:[/?]?>|&|\Z)|[\s;,]+[^\s=;,<>"']{1,64}\s*=""")
# In a body that is followed: a "&" that may begin such an entity (also one that goes on in the next chunk) is no separator.
_SEPARATOR = re.compile(rb"&(?!\#?\w{1,10};|\#?\w{0,10}\Z)")
_LONG_PAIR_END = re.compile(rb"&(?!\#?\w{1,10};)|\r?\n(?=[^\s=&]{1,64}=)")
# JSON in a body of pairs that was not encoded for it (an encoded form has neither of the two characters).
_RAW_JSON = re.compile(rb'\{[\s\x00]*"')

_MARKUP = re.compile(rb"(?:\xef\xbb\xbf)?\s*<[A-Za-z!?/]")
_TAG = re.compile(rb"(?:<|%3[Cc]|\\u003[Cc])[A-Za-z!?/]")  # as written, in a form, in a JSON string

_BOUNDARY = re.compile(r'(?i)\bboundary\s*=\s*(?:"([^"\r\n]{1,200})"|([^\s;,"]{1,200}))')
_FIRST_LINE = re.compile(rb"--([^\r\n]{1,200}?)[ \t]*\r?\n(?=[^\r\n]{0,200}(?:\r?\n|:))")
_BLANK_LINE = re.compile(rb"\r?\n\r?\n")
_PART_NAME = re.compile(
    rb'(?i)(?<![\w*-])(?P<file>file)?name\*?[ \t]*=[ \t]*(?:"(?P<quoted>(?:[^"\\\r\n]|\\[^\r\n])*+)"?|(?P<bare>[^;\r\n]*))'
)


def _may_embed(raw: bytes) -> bool:
    return b"=" in raw or b'"' in raw or b"%" in raw


def _json_at(text: bytes) -> int:
    """Where the JSON document of a text starts (behind a short prefix, if any); -1 when the text is something else."""
    if _JSON_START.match(text):
        return 0
    m = _JSON_MEMBER.search(text)
    if m is None or b"=" in text[: m.start()] or b"&" in text[: m.start()]:
        return -1
    return m.start()


def _is_document(value: bytes) -> bool:
    """Whether a (percent-encoded) value is itself JSON, a list of pairs or markup, judged by its start."""
    text = unquote_to_bytes(value.replace(b"+", b" "))
    return _json_at(text) >= 0 or _PAIRS_START.match(text) is not None or _MARKUP.match(text) is not None


def _known_again(beginning: bytes, data: bytes, start: int, end: int) -> int:
    """Where ``data[start:end]``, the end of a text too long to be remembered, can be read again.

    In JSON or a list of pairs nowhere: which field it begins in is unknown. In markup at the next tag (there is no ``<``
    in an attribute). Prose has no fields that could go on here.
    """
    if _MARKUP.match(unquote_to_bytes(beginning.replace(b"+", b" "))):
        tag = _TAG.search(data, start, end)
        return tag.start() if tag else end
    return end if _is_document(beginning) else start


def _utf16(data: bytes) -> str | None:
    """The codec of a UTF-16 JSON body: some parsers detect it by the NULs in the first bytes (RFC 4627 section 3)."""
    first = data[:4]
    nuls = tuple(b == 0 for b in first)
    if first[:2] == b"\xff\xfe" or nuls == (False, True, False, True):
        return "utf-16-le"
    if first[:2] == b"\xfe\xff" or nuls == (True, False, True, False):
        return "utf-16-be"
    return None


def _part_delimiter(content_type: str | None, head: bytes) -> bytes | None:
    """``--<boundary>`` of a multipart body, or None when it is not one."""
    declared = (content_type or "").lstrip().lower().startswith("multipart/")
    if declared:
        m = _BOUNDARY.search(content_type or "")
        value = (m.group(1) or m.group(2)).strip() if m else ""
        delimiter = b"--" + value.encode("latin-1", "replace")
        if value and (delimiter in head or delimiter.startswith(head)):
            return delimiter
    first = _FIRST_LINE.match(head)
    if first and (declared or b"content-disposition" in head[:1024].lower()):
        return b"--" + first.group(1)
    return None


class GapScan(Protocol):
    """Follows a body past the captured head, to know which field the captured tail starts in."""

    def feed(self, data: bytes) -> None: ...

    def tail(self, lead: bytes, data: bytes, hits: Hits) -> bytes | None:
        """``data`` without the values of the named fields; None when the position was lost (keep nothing of it).

        ``lead``: bytes in front of ``data`` that were not fed yet and are not shown either.
        """
        ...


class Minimiser:
    """Leaves the values of the named fields out of what an event stores. ``hits`` collects the names that applied."""

    def __init__(self, names: Iterable[str]) -> None:
        self._names = {key: n for n in names if (key := normalize_name(n))}
        # Names are looked up for every pair and key of every request; the inputs come from the client, hence the bound.
        self.field: Callable[[bytes], str | None] = lru_cache(maxsize=4096)(self._field)

    def _field(self, name: bytes) -> str | None:
        """The configured name that ``name`` falls under."""
        raw = name.replace(b"+", b" ")
        for _ in range(3):  # as written, %E6%B0%8F%E5%90%8D / user%5Bname%5D, and encoded twice
            for text in _spellings(raw):
                for part in _NAME_PARTS.split(text):
                    found = self._names.get(normalize_name(part))
                    if found is not None:
                        return found
            decoded = unquote_to_bytes(raw)
            if decoded == raw:
                break
            raw = decoded
        return None

    def is_named(self, text: str) -> bool:
        """Whether ``text`` as a whole is one of the configured names."""
        return normalize_name(text) in self._names

    # ------------------------------------------------------------------------------------------- entry points
    # An error in here costs the value, never the event: a request that makes this code fail must not go unrecorded.
    def url(self, text: str, hits: Hits) -> str:
        """A query string or a header value (both are Latin-1 text of the bytes that were sent)."""
        raw = text.encode("latin-1", "replace")
        if not _may_embed(raw):
            return text
        hits.steps = 0
        try:
            kept = self.text(raw, hits)
        except Exception:
            log.exception("gate: a value could not be read and is left out (gate.capture_omit_fields)")
            return shape(text)
        return text if kept == raw else kept.decode("latin-1")

    def body(self, data: bytes, content_type: str | None, hits: Hits) -> bytes:
        """The start of a body (or all of it)."""
        hits.steps = 0
        try:
            return self._body(data, content_type, hits)
        except Exception:
            log.exception("gate: a request body could not be read and is left out (gate.capture_omit_fields)")
            return shape(data.decode("utf-8", "replace")).encode()

    def _body(self, data: bytes, content_type: str | None, hits: Hits) -> bytes:
        codec = _utf16(data)
        if codec is not None:
            raw = data.decode(codec, "replace").encode("utf-8", "replace")
            kept = self.text(raw, hits)
            return data if kept == raw else kept.decode("utf-8", "replace").encode(codec)
        delimiter = _part_delimiter(content_type, data)
        if delimiter is not None:
            return _apply(data, self.parts(data, delimiter, hits))
        return self.text(data, hits)

    def follow(self, content_type: str | None, head: bytes) -> GapScan:
        """A scan that has read ``head`` and expects the bytes behind it."""
        scan: GapScan
        delimiter = _part_delimiter(content_type, head)
        if _utf16(head) is not None:
            return _LostGap()
        if delimiter is not None:
            scan = _PartGap(self, delimiter)
        elif (at := _json_at(head)) >= 0:
            scan, head = _JsonGap(self), head[at:]
        elif _MARKUP.match(head):
            return _MarkupGap(self)
        else:
            scan = _PairGap(self)
        scan.feed(head)
        return scan

    # ------------------------------------------------------------------------------------------------ scanners
    def text(self, data: bytes, hits: Hits, depth: int = 0) -> bytes:
        if depth <= MAX_NESTING:
            return _apply(data, self.pairs(data, hits, depth))
        return (_omitted(data, data.decode("utf-8", "replace")) if _is_document(data) else None) or data

    def pairs(self, data: bytes, hits: Hits, depth: int = 0) -> list[_Edit]:
        """The edits for a text of ``name=value`` pairs and JSON documents, in any mixture."""
        edits: list[_Edit] = []
        start = 0
        while start < len(data):
            if hits.steps > MAX_STEPS:
                edits.append(_Edit(start, len(data), shape(data[start:].decode("utf-8", "replace")).encode()))
                break
            m = _PAIR_END.search(data, start)
            end, following = m.span() if m else (len(data), len(data))
            start = max(following, self._pair(data, start, end, edits, hits, depth))
        return edits

    def _pair(
        self,
        data: bytes,
        start: int,
        end: int,
        edits: list[_Edit],
        hits: Hits,
        depth: int,
        in_quotes: bool = False,
    ) -> int:
        """Read ``data[start:end]``. Returns how far it read: a JSON document may hold a ``&`` and go beyond ``end``."""
        encoded = True
        member = -1  # where the next {"key": starts
        pos = start
        while pos < end:
            hits.steps += 1
            if hits.steps > MAX_STEPS:
                edits.append(_Edit(pos, end, shape(data[pos:end].decode("utf-8", "replace")).encode()))
                return end
            eq = data.find(b"=", pos, end)
            stop = eq if eq >= 0 else end
            if member < pos:
                m = _JSON_MEMBER.search(data, pos, end)
                member = m.start() if m else end
            starts = _JSON_START.match(data, pos) is not None
            if starts or member < stop:
                scan = _JsonScan(self, hits, depth)
                pos = scan.feed(data, edits, pos if starts else member, one=True)
                continue
            field = self._name(data, pos, eq) if eq >= 0 else None
            if field is None and encoded and data.find(b"%", pos, stop) >= 0:
                encoded = False  # once: the decoded text holds everything up to ``end``
                if self._encoded(data, pos, end, edits, hits, depth):
                    return end
            if eq < 0:
                return end
            begin, stop, pos = eq + 1, end, eq + 1
            quoted = _QUOTES.match(data, eq + 1)
            whole = quoted is not None and _AFTER_QUOTES.match(data, quoted.end()) is not None
            if quoted and whole:
                begin, stop = quoted.span(quoted.lastindex or 0)
            elif quoted and field is not None:
                # It goes on behind the quotes, or the text is cut in the name of the next attribute.
                m = _PAIR_END.search(data, quoted.end())
                stop = m.start() if m else len(data)
            if field is not None:
                raw = data[begin:stop]
                decoded = unquote_to_bytes(raw.replace(b"+", b" "))
                _omit(edits, hits, field, begin, raw, decoded.decode("utf-8", "replace"))
                if not whole:
                    return stop
            elif whole and not in_quotes:  # a text of its own
                self._pair(data, begin, stop, edits, hits, depth, in_quotes=True)
            # Quotes in quotes are no text of their own (the nesting would be up to the client): go on inside them.
            if quoted and whole and (field is not None or not in_quotes):
                pos = quoted.end()
        return pos

    def _name(self, data: bytes, start: int, eq: int) -> str | None:
        whole = data[max(start, eq - MAX_NAME_BYTES) : eq].rstrip()
        last = _NAME_EDGE.split(whole)[-1]
        return self.field(last) or (self.field(whole) if len(last) != len(whole) else None)

    def _encoded(self, data: bytes, start: int, end: int, edits: list[_Edit], hits: Hits, depth: int) -> bool:
        written = data[start:end].replace(b"+", b" ")
        decoded = unquote_to_bytes(written)
        kept = decoded if decoded == written else self.text(decoded, hits, depth + 1)
        if kept == decoded:
            return False
        edits.append(_Edit(start, end, quote(kept, safe="=[]:/?@!$'()*,;").encode(), True))
        return True

    def parts(self, data: bytes, delimiter: bytes, hits: Hits) -> list[_Edit]:
        """The edits for a multipart body."""
        edits: list[_Edit] = []
        pos = data.find(delimiter)
        while pos >= 0:
            start = pos + len(delimiter)
            following = data.find(b"\n" + delimiter, start)
            end = following
            if end < 0:
                # The last part. The capture may end inside the next delimiter, which is not part of the value.
                cut = data.rfind(b"\n--", start)
                end = cut if cut >= 0 and delimiter.startswith(data[cut + 1 :]) else len(data)
            if end > start and end < len(data) and data[end - 1 : end] == b"\r":
                end -= 1
            if data[start : start + 2] != b"--":  # not the closing delimiter
                self._part(data, start, end, edits, hits)
            pos = following + 1 if following >= 0 else -1
        return edits

    def _part(self, data: bytes, start: int, end: int, edits: list[_Edit], hits: Hits) -> None:
        blank = _BLANK_LINE.search(data, start, end)
        params = list(_PART_NAME.finditer(data, start, blank.start() if blank else end))
        name = next((m for m in params if not m.group("file")), None)
        field = self.field(_param(name)[2].replace(b"\\", b"")) if name else None
        # Headers cut before the name: it cannot be known whether the file belongs to a named field.
        if field is not None or (name is None and blank is None):
            for m in params:
                if m.group("file"):
                    begin, stop, raw = _param(m)
                    value = _omitted_filename(raw, cut=stop == len(data))
                    if value is not None:
                        edits.append(_Edit(begin, stop, value))
        if blank is None:
            return
        raw = data[blank.end() : end]
        if field is not None:
            _omit(edits, hits, field, blank.end(), raw, raw.decode("utf-8", "replace"))
        elif _may_embed(raw):
            kept = self.text(raw, hits)
            if kept != raw:
                edits.append(_Edit(blank.end(), end, kept, True))


def _param(m: re.Match[bytes]) -> tuple[int, int, bytes]:
    group = "quoted" if m.group("quoted") is not None else "bare"
    return m.start(group), m.end(group), m.group(group)


class _JsonScan:
    """A position in a JSON text, and what follows from it for the next value.

    A hand-written scan because the text is usually incomplete: cut at the capture limit, or entered in the middle. It
    can stop after any byte and go on with the next chunk. Without ``edits`` it only follows the text.
    """

    __slots__ = ("depth", "escaped", "fields", "hits", "omit", "quoted", "stack", "string", "whole")

    def __init__(self, fields: Minimiser, hits: Hits, depth: int = 0) -> None:
        self.fields = fields
        self.hits = hits
        self.depth = depth
        self.stack: list[str | None] = []  # per open container: the named field it belongs to
        self.omit: str | None = None  # the named field the next value belongs to (until "," or a bracket)
        self.quoted = False  # inside a string
        self.escaped = False  # ... right behind a backslash
        self.string = b""  # the current or last string, raw, up to CONTEXT_BYTES
        self.whole = True  # ``string`` is all of it

    @property
    def inside(self) -> str | None:
        return self.stack[-1] if self.stack else None

    def feed(
        self, data: bytes, edits: list[_Edit] | None = None, start: int = 0, *, one: bool = False
    ) -> int:
        """Read ``data`` from ``start`` on; ``one``: only to the end of the first document. Returns where it stopped."""
        i = self._string(data, start, edits) if self.quoted else start
        search = (_JSON_MARK if edits is None else _JSON_TOKEN).search
        while (m := search(data, i)) is not None:
            i = m.end()
            token = data[m.start()]
            if token == _QUOTE:
                self.quoted, self.string, self.whole = True, b"", True
                i = self._string(data, i, edits)
            elif token in b"{[":
                self.stack.append(self.inside or self.omit)
                self.omit = None
            elif token in b"}]":
                if self.stack:
                    self.stack.pop()
                self.omit = None
                if one and not self.stack:
                    return i
            elif token == _COMMA:
                self.omit = None
            elif token == _COLON:
                key = json_unescape(self.string) if len(self.string) <= MAX_NAME_BYTES else ""
                self.omit = self.fields.field(key.encode("utf-8", "replace"))
            elif edits is not None and m.group(0) != b"null":
                field = self.inside or self.omit
                if field is not None:  # a number, true, false: a string in its place keeps the document valid
                    marker = shape(m.group(0).decode("latin-1")) if self.hits.total() < MAX_SHAPES else "*"
                    edits.append(_Edit(m.start(), i, f'"{marker}"'.encode()))
                    self.hits[field] += 1
        return len(data)

    def _string(self, data: bytes, start: int, edits: list[_Edit] | None) -> int:
        """Read the string whose content goes on at ``start``. Returns the position behind it."""
        i = start
        if self.escaped and i < len(data):
            i += 1
            self.escaped = False
        m = _JSON_STRING.match(data, i)
        end = m.end() if m else i
        if data[end : end + 1] == b"\\":
            end += 1
            self.escaped = True
        closed = end < len(data)
        before, known = self.string, self.whole
        self.string = before + data[start : min(end, start + CONTEXT_BYTES - len(before))]
        self.whole = known and len(before) + end - start <= CONTEXT_BYTES
        self.quoted = not closed
        if edits is not None and end > start:
            is_key = closed and _JSON_COLON.match(data, end + 1) is not None
            self._rewrite(data, start, end, is_key, before, known, edits)
        return end + 1 if closed else end

    def _rewrite(
        self,
        data: bytes,
        start: int,
        end: int,
        is_key: bool,
        before: bytes,  # what of the string came in earlier chunks ...
        known: bool,  # ... and whether that is all of it
        edits: list[_Edit],
    ) -> None:
        raw = data[start:end]
        field = self.inside or (None if is_key else self.omit)
        if field is not None:
            text = json_unescape(raw)
            if is_key and (_PLAIN_KEY.fullmatch(text) or self.fields.is_named(text)):
                return
            _omit(edits, self.hits, field, start, raw, text)
            return
        if is_key or not (_may_embed(raw) or _may_embed(before)):
            return
        if known:
            document = json_unescape(before + raw).encode("utf-8", "replace")
            kept = self.fields.text(document, self.hits, self.depth + 1)
            if kept != document:
                # Entered in the middle, the edits have no counterpart in ``raw``: leave the rest of the string out.
                edits.append(
                    _Edit(start, end, shape(json_unescape(raw)).encode() if before else _escaped(kept))
                )
            return
        beginning = json_unescape(before).encode("utf-8", "replace")
        at = _known_again(beginning, raw, 0, len(raw))
        if at:
            edits.append(_Edit(start, start + at, shape(json_unescape(raw[:at])).encode()))
        rest = json_unescape(raw[at:]).encode("utf-8", "replace")
        kept = self.fields.text(rest, self.hits, self.depth + 1)
        if kept != rest:
            edits.append(_Edit(start + at, end, _escaped(kept)))


class _LostGap:
    def feed(self, data: bytes) -> None:
        return

    def tail(self, lead: bytes, data: bytes, hits: Hits) -> bytes | None:
        return None


class _JsonGap:
    def __init__(self, fields: Minimiser) -> None:
        self.scan = _JsonScan(fields, Hits())
        self.followed = 0
        self.lost = False

    def feed(self, data: bytes) -> None:
        self.followed += len(data)
        self.lost = self.lost or self.followed > MAX_FOLLOW_BYTES
        if not self.lost:
            self.scan.feed(data)
            self.lost = len(self.scan.stack) > MAX_FOLLOW_DEPTH

    def tail(self, lead: bytes, data: bytes, hits: Hits) -> bytes | None:
        if self.lost:
            return None
        scan = copy.copy(self.scan)
        scan.stack, scan.hits = list(scan.stack), hits
        scan.feed(lead)
        edits: list[_Edit] = []
        scan.feed(data, edits)
        return _apply(data, edits)


class _MarkupGap:
    """The tail of a markup body goes on at its first tag; what is in front of it may be the rest of an attribute."""

    def __init__(self, fields: Minimiser) -> None:
        self.fields = fields

    def feed(self, data: bytes) -> None:
        return

    def tail(self, lead: bytes, data: bytes, hits: Hits) -> bytes | None:
        tag = _TAG.search(data)
        if tag is None:
            return None
        cut = data[: tag.start()]
        kept = self.fields.text(data[tag.start() :], hits)
        return shape(cut.decode("utf-8", "replace")).encode() + kept if cut else kept


class _Unit:
    """The start of the pair / part a scan is in: up to CONTEXT_BYTES, and whether that is all of it so far."""

    def __init__(self, edge: bytes = b"") -> None:
        self.start = b""
        self.whole = True
        self.edge = edge  # the last bytes read: a separator may be split between two chunks

    def advance(self, data: bytes, keep: int, last_start: Callable[[bytes], int]) -> None:
        """``last_start``: where in a window the last unit begins (0: none begins). ``keep``: how far it looks back."""
        window = self.edge + data
        begin = last_start(window)
        if begin > 0:
            self.start = window[begin : begin + CONTEXT_BYTES]
            self.whole = len(window) - begin <= CONTEXT_BYTES
        else:
            self.whole = self.whole and len(self.start) + len(data) <= CONTEXT_BYTES
            self.start += data[: max(0, CONTEXT_BYTES - len(self.start))]
        self.edge = window[-keep:]


class _PairGap:
    def __init__(self, fields: Minimiser) -> None:
        self.fields = fields
        self.unit = _Unit()
        self.steps = 0
        self.lost = False

    def _last_start(self, window: bytes) -> int:
        begin = 0
        at = window.rfind(b"&")
        while at >= 0 and not begin:
            self.steps += 1
            begin = at + 1 if _SEPARATOR.match(window, at) else 0
            at = window.rfind(b"&", 0, at)
        for m in _PAIR_END.finditer(window, begin):
            self.steps += 1
            if m.group(0) != b"&":
                begin = m.end()
        return begin

    def feed(self, data: bytes) -> None:
        # ``data={"memo":"a & b","name":"Taro"}``: a "&" in a string looks like the end of the pair.
        self.lost = self.lost or _RAW_JSON.search(self.unit.edge + data) is not None
        if not self.lost:
            self.unit.advance(data, _PAIR_EDGE, self._last_start)
            self.lost = self.steps > MAX_FOLLOW_STEPS

    def tail(self, lead: bytes, data: bytes, hits: Hits) -> bytes | None:
        if self.lost:
            return None
        start, whole = self.unit.start, self.unit.whole
        # Of a long pair the names are enough: they say which field its value belongs to. The edge: the next pair may
        # begin in the last bytes in front of the tail.
        names = start[: start.rfind(b"=") + 1]
        full = (start if whole else names + self.unit.edge) + lead + data
        skip = len(full) - len(data)
        name, _, value = start.partition(b"=")
        edits = self.fields.pairs(full, hits)
        if not whole:
            m = _LONG_PAIR_END.search(full, len(names))
            known = _known_again(value or name, full, skip, m.start() if m else len(full))
            edits = _leave_out(full, skip, known, edits)
        return _apply(full, edits, skip)


class _PartGap:
    def __init__(self, fields: Minimiser, delimiter: bytes) -> None:
        self.fields = fields
        self.delimiter = delimiter
        self.opening = b""  # what stood in front of ``unit``: nothing before the first delimiter was read
        self.unit = _Unit(b"\n")  # the first delimiter has no line break in front

    def _last_start(self, window: bytes) -> int:
        at = window.rfind(b"\n" + self.delimiter)
        if at < 0:
            return 0
        self.opening = self.delimiter
        return at + 1 + len(self.delimiter)

    def feed(self, data: bytes) -> None:
        self.unit.advance(data, len(self.delimiter), self._last_start)

    def tail(self, lead: bytes, data: bytes, hits: Hits) -> bytes | None:
        start, whole = self.unit.start, self.unit.whole
        context, content = self.opening + start, b""
        if not whole:
            blank = _BLANK_LINE.search(start)
            if blank is None:
                return None  # more than CONTEXT_BYTES of part headers
            # The edge: a delimiter may begin in the last bytes in front of the tail.
            context = self.opening + start[: blank.end()] + self.unit.edge
            content = start[blank.end() :]
        full = context + lead + data
        skip = len(full) - len(data)
        edits = self.fields.parts(full, self.delimiter, hits)
        if not whole:
            end = full.find(b"\n" + self.delimiter, len(self.opening))
            known = _known_again(content, full, skip, end if end >= 0 else len(full))
            edits = _leave_out(full, skip, known, edits)
        return _apply(full, edits, skip)


def _leave_out(data: bytes, start: int, end: int, edits: list[_Edit]) -> list[_Edit]:
    """The edits with ``data[start:end]`` left out, whatever the scan made of it."""
    end = max([end, *(e.end for e in edits if e.start < end)])  # a JSON string may hold the "&" at ``end``
    if end <= start:
        return edits
    marker = shape(data[start:end].decode("utf-8", "replace")).encode()
    return [_Edit(start, end, marker), *(e for e in edits if e.start >= end)]
