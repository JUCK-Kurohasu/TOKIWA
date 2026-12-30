"""Masking of secrets / PII before storage or LLM submission (NFR: 秘匿).

Applied by: the Gate (before shipping events), ingest normalizers, and every prompt builder via
``tokiwa.llm.prompting``. Patterns err on the side of masking. Masked values keep a short type tag so the LLM
still knows *what* was there (e.g. ``[REDACTED:jwt]``), which matters for triage of credential attacks.

The rules go over a text as it stands and, with ``llm.redaction.match_encoded``, over the same text with its escaping undone
layer by layer (:mod:`tokiwa.llm.unescape`): a rule describes a value as it is typed, and need not know in how many ways it can
be recorded. What they find there is replaced in the original, unless it is part of an attack the detectors can read
(``_find_encoded``).
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterable, Iterator
from typing import Any, NamedTuple

from tokiwa import payload_shapes
from tokiwa.config import RedactionSettings, get_settings
from tokiwa.llm.unescape import MARKS, peel, unmarked

# secret_param (#184): the left edge of the parameter name is pinned, so a name that merely *ends* in a secret-like
# word (``xtoken=``, ``bypass=``, ``compass:``) is not masked, while the usual compound names still are. A name
# starts (any of):
#   - at a non-alphanumeric boundary: line start, ``?`` ``&`` ``;`` space ``{`` ``,`` quotes AND the separators
#     ``_`` ``-`` ``.`` ``/`` ``[``, so ``access_token=``, ``db_password=``, ``X-Amz-Security-Token=`` and
#     ``client_secret=`` keep matching on their ``token`` / ``password`` / ``secret`` part;
#   - at a camelCase hump (``accessToken``, ``dbPassword``): lower-case or digit, then an upper-case keyword letter;
#   - right after a well-known glued prefix (``csrftoken``, ``authtoken``, ``accesstoken``, ``apitoken`` ...).
# What does NOT start a name: an arbitrary glued prefix (``xtoken``). TODO(verify): the glued-prefix list is a
# judgement call, not measured on real traffic; a missing prefix means a clear-text value, so add rather than drop.
_GLUED_PREFIXES = (
    "csrf",
    "xsrf",
    "auth",
    "access",
    "refresh",
    "bearer",
    "session",
    "api",
    "client",
    "jwt",
    "db",
)
# Keyword part of a parameter name (#36 adds passphrase, OTP, CVV/CVC, credential(s), sessid and the framework session
# cookie names; ``code`` and ``sig`` / ``signature`` are deliberately NOT here: generic names, ADR-0011, docs/deception.md
# section 3). ``phpsessid`` / ``jsessionid`` are listed whole because ``sessid`` / ``sessionid`` after ``php`` / ``j`` is
# not at a name boundary. ``X-Amz-Credential=<access key id>/<date>/...`` (SigV4 presigned URL) is the one ``credential``
# that is not masked: it carries the key *id* (an identifier, not the secret), and a decoy AWS key used that way is a
# documented trip position (docs/deception.md section 3).
# Each with what it begins with, in lower case: only there is the pattern tried (``_secrets``), because trying it at every
# character is by far the slowest step of the masking.
_KEYWORDS = {
    "pass": r"pass(?:word|wd|phrase)?",
    "pwd": r"pwd",
    "secret": r"secret",
    "token": r"token",
    "api": r"api[_-]?key",
    "access": r"access[_-]?key",
    "auth": r"auth",
    "oauth": r"oauth",
    "sess": r"sess(?:ion(?:id)?|id)",
    "otp": r"otp",
    "totp": r"totp",
    "hotp": r"hotp",
    "cv": r"cv[vc]2?",
    "credential": r"credential(?<!amz-credential)(?<!amz_credential)s?",
    "phpsessid": r"phpsessid",
    "jsessionid": r"jsessionid",
    "connect.sid": r"connect\.sid",
    "asp.net_sessionid": r"asp\.net_sessionid",
}
# ``pin`` is a four-letter word that ends ``spin`` / ``opin`` ... and appears in compounds (``map_pin``): it only counts
# as a whole name, so it does NOT go through the shared left-edge rule above (no glued prefix, no camelCase, no
# ``_`` ``-`` ``.`` ``/`` ``[`` in front).
_PIN = r"(?<![A-Za-z0-9_.\-/\[])pin"
_KEYWORD_STARTS = (*_KEYWORDS, "pin")
_NAME_START = (
    r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z]))|"
    + "|".join(f"(?<={p})" for p in _GLUED_PREFIXES)
    + r")"
)


# After "name<sep>": a double-quoted value (escapes allowed), a single-quoted value, or a plain run (#36). Quoted values
# are masked across spaces. Linear on any input: the character classes of the alternatives are disjoint and the
# repetition is possessive, so there is nothing to backtrack into; a value cut by truncation (no closing quote, a line
# end or the end of the string) is masked to there instead of falling back to "first word only".
def _secret_param(end: str) -> re.Pattern[str]:
    """``end``: the characters that end a value wherever they stand, also between quotes."""
    return re.compile(
        r"(?i)(?P<pre>(?:"
        + _NAME_START
        + f"(?:{'|'.join(_KEYWORDS.values())})|{_PIN}"
        + r")[\"']?\s*[=:]\s*)"
        rf"(?:\"(?P<dq>(?:[^\"\\{end}]|\\[^{end}]|\\)*+)(?:\"|(?=[{end}])|\Z)"
        rf"|'(?P<sq>[^'{end}]*+)(?:'|(?=[{end}])|\Z)"
        rf"|(?P<raw>[^&\s\"',;}}{{{end}]{{3,}}))"
    )


_SECRET_PARAM = _secret_param(r"\r\n")

# Prose guard (#184): "Your password: must be at least 8 characters" is a sentence, not a credential. A match is let
# through only when ALL of these hold, so every doubtful form stays masked (a leaked secret costs more than a
# lost word): the separator is ``:`` followed by whitespace (``password=must`` stays masked), the word before the
# name is purely alphabetic and separated by whitespace (so ``user=bob password: x``, line starts, JSON, YAML
# and header-style lines are all still masked), and the value is a plain lower-case English function word from the
# list below. ``for user bob password: hunter`` is masked: "hunter" is not on the list.
_PROSE_WORD_BEFORE = re.compile(r"[A-Za-z]{2,}[ \t]+$")
# Characters in front of the name that are read for that word. More blanks than this are not a sentence, and the value is
# masked.
_PROSE_LOOK_BACK = 64
_PROSE_VALUES = frozenset(
    [
        "must",
        "should",
        "shall",
        "cannot",
        "cant",
        "will",
        "would",
        "could",
        "can",
        "may",
        "not",
        "required",
        "missing",
        "invalid",
        "incorrect",
        "wrong",
        "expired",
        "empty",
        "blank",
        "too",
        "does",
        "did",
        "has",
        "have",
        "had",
        "was",
        "were",
        "been",
        "being",
        "are",
        "the",
        "this",
        "that",
        "your",
        "their",
        "please",
    ]
)
_PROSE_KEY_TAIL = re.compile(r"[A-Za-z]:[ \t]+$")  # name, colon, spaces; no quote on either side

# E-mail (#36). This one also finds an address in encoded text, as well as it can be told there. (Where the decoded text is looked
# at, too, a narrower one takes its place: ``_IN_DECODED``.) The "@" may be written ``%40`` / ``%2540`` (an address in a URL or a
# form body), full-width ``＠`` or the small ``﹫`` (NFKC folds both to "@"), and the local part / domain may use full-width
# letters and the NFKC-equivalent dots ``．`` ``。`` ``｡`` ``﹒``; the domain may be an IDN (any Unicode letter or digit). Every
# part is bounded, so no input is quadratic: the local part is at most 64 characters (RFC 5321), a label 63, 16 labels.
_AT = r"(?:@|%(?:25)?40|＠|﹫)"
_LOCAL = r"A-Za-z0-9._+\-０-９Ａ-Ｚａ-ｚ．。｡﹒＋－＿"
_DOT = r"[.．。｡﹒]"
_LABEL = r"[^\W_](?:[\w\-]{0,61}[^\W_])?"
_TLD = r"(?:xn--[A-Za-z0-9\-]{2,59}|[^\W\d_]{2,24})"
_DOMAIN = r"(?:" + _LABEL + _DOT + r"){1,16}" + _TLD
_EMAIL = re.compile(rf"[{_LOCAL}%％]{{1,64}}{_AT}{_DOMAIN}")

# A word ends where the ASCII letters, digits and "_" end, whatever language stands next to it. (For ``\b`` and ``\w`` a kana or a
# kanji is a letter, too, but Japanese is written without blanks.)
_WORD = "A-Za-z0-9_"
_B = r"(?a:\b)"
_END = r"(?:(?a:\b)|(?![A-Za-z0-9_-]))"  # of a token, whose last character may be a "-"


def _url_credentials(user: str, password: str) -> re.Pattern[str]:
    """``user`` and ``password``: one character of each.

    The scheme length is bounded (#36): "a.a.a.a. ..." made every start position scan to the end of the text (quadratic).
    """
    return re.compile(rf"(?i){_B}([a-z][a-z0-9+.-]{{0,31}}://)((?:{user})+):((?:{password})+)@")


# Where a JSON string or a field of a query ends, the URL in it ends as well, and an "@" behind that belongs to an address in the
# next field: ``{"url":"http://localhost:80","to":"a@b.co"}``, ``url=http://localhost:80&to=a@b.co``. A quote or a "&" alone does
# not end it, because a password may hold one.
_IN_URL = r"(?![\"'][,:;}\])>]|&[\w.\[\]-]{1,64}=)"
_URL_CREDENTIALS = _url_credentials(rf"{_IN_URL}[^/\s:@]", rf"{_IN_URL}[^/\s@]")

# Between the groups of a number: a blank, or any of the dashes an input method or a word processor makes of a hyphen.
_DASHES = "-‐‑‒–—―−－ー"
_SEP = f"[{_DASHES} \u00a0\u3000]"
# Cards and My Numbers have 12 digits or more: a text without such a run needs none of the searches below.
_LONG_NUMBER = re.compile(rf"\d(?:[{_DASHES} .\u00a0\u3000]?\d){{11}}")
# (In the patterns for numbers the look-behind comes after the first character: a pattern that begins with a character is
# searched for several times as fast as one that begins with a condition.)
_CARD = re.compile(rf"\d(?<![{_WORD}]\d)(?:[ -]?\d){{12,18}}(?![{_WORD}])")
# Other digits may stand in front of a card or behind it (``10:30 4111 1111 1111 1111``, ``... 1111 2 people``), and the run as a
# whole is no card number then. So the groups a card is printed in are looked for on their own, with any separator, and only
# where they begin like one (a list of years or of small ids would pass the check digit now and then). TODO(verify): the
# leading digits are written from memory of the issuer ranges (2 = 22-27, 3 = 30 / 34-39, 4, 5, 6), not checked.
_CARD_GROUPS = re.compile(
    rf"(?:2(?<![{_WORD}]2)[2-7]|3(?<![{_WORD}]3)[04-9]|[456](?<![{_WORD}][456])\d)"
    rf"(?:\d{{2}}{_SEP}(?:\d{{4}}{_SEP}\d{{4}}{_SEP}\d{{4}}|\d{{6}}{_SEP}\d{{4,5}})|\d{{11,17}})(?![{_WORD}])"
)
# Dots as separators (``4111.1111.1111.1111``): only in groups of four (an IPv4 address has at most 3 digits per part).
_CARD_DOT = re.compile(rf"\d(?<![{_WORD}]\d)\d{{3}}\.\d{{4}}\.\d{{4}}\.\d{{1,7}}(?![{_WORD}])")
_IPV4 = re.compile(rf"\d(?<![{_WORD}]\d)\d{{0,2}}\.(?:\d{{1,3}}\.){{2}}\d{{1,3}}(?![{_WORD}])")

# Japanese phone numbers (#36). TODO(verify): the formats below are written from memory of the number plan (総務省
# 電気通信番号計画), not checked against the primary source: fixed lines are 10 digits starting 0 + area code
# (``03-1234-5678``, ``06-``, ``011-``, ``0123-45-6789``), mobile 070 / 080 / 090 and "IP phone" 050 are 11 digits.
# Toll-free / navi-dial numbers (0120, 0800, 0570) are business lines and are not masked. The ``+81`` form, which has the
# same digits without the leading 0, has a rule of its own below.
# The neighbours matter for the honeytokens and for IDs: a number must not touch a word character ("dbg_0312345678abc"),
# nor ``-`` / ``+`` / ``.`` / ``/`` in front (``/users/0312345678`` is an object id, not a phone), and without any
# separator it must start with ``0`` + a non-zero digit (a ``00`` run is a zero-padded id).
_PHONE = re.compile(
    rf"(?:0(?<![{_WORD}+\-./]0)[1-9](?:\d{{0,3}}(?:{_SEP}\d{{1,4}}{_SEP}\d{{4}}|\.\d{{1,4}}\.\d{{4}}(?!\.\d))|\d{{8,9}})"
    rf"|\((?<![{_WORD}+\-./]\()0[1-9]\d{{0,3}}\){_SEP}?\d{{1,4}}{_SEP}?\d{{4}})"  # (03) 1234-5678
    rf"(?![{_WORD}])(?!-\d)"
)
# 060 was added for mobile phones in December 2024, but the carriers have put off its use: there may be no such numbers yet.
# TODO(verify): this is from summaries of the announcement (総務省), not from the announcement itself.
_MOBILE_PREFIXES = frozenset({"050", "060", "070", "080", "090"})


# The ``+81`` form. It is seldom recorded as it was typed: a form or a query holds ``%2B81+90-1234-5678`` or
# ``%2B81%2090-...``, a URL inside a parameter ``%252B81...``, some JSON writers write ``\u002B81...``, and web server
# logs write non-ASCII characters as ``\xE3\x81...``. So every character around the digits is looked for in all of its
# spellings, in the text as it stands: this rule does not need the decoded text.
def _spelled(chars: str) -> str:
    """One of ``chars``: as it is, percent-encoded (once or twice), or as a ``\\xHH`` or ``\\uHHHH`` escape."""
    escaped = ("".join(rf"(?:%(?:25)?|\\x){b:02x}" for b in c.encode()) + rf"|\\u{ord(c):04x}" for c in chars)
    return f"(?:[{re.escape(chars)}]|(?i:{'|'.join(escaped)}))"


_GAP = _spelled(" \u00a0\u3000.+-‐‑‒–—―−－ー")  # "+" is what a form makes of a space
_PAREN = _spelled("()")
# An encoded plus is a plus sign wherever it stands. A plain "+" behind a letter or a digit is a space in a form
# (``room+81+1234``) or a sum, so it counts only where it stands free, or behind an escape (``\n+81``, ``%22+81``,
# ``\u306f+81``), whose last character only looks like a letter or a digit. The look-behinds come after the "+": a
# pattern whose branches all start with a literal skips quickly to the next candidate.
_PLUS = (
    r"(?:\+(?:(?<![A-Za-z0-9_+]\+)|(?<=\\[nrt]\+)|(?<=%[0-9A-Fa-f]{2}\+)|(?<=\\x[0-9A-Fa-f]{2}\+)"
    r"|(?<=[%\\]u[0-9A-Fa-f]{4}\+))|%(?:25)?2[Bb]|\\x2[Bb]|\\u002[Bb])"
)
# Between two digits stands one separator at most, with or without a parenthesis, so a list of signed readings
# (``+81.5 +12.3 -45.6``) is no number.
_BETWEEN = rf"(?:{_GAP}?{_PAREN}?|{_PAREN}{_GAP})"
# ``+81``, perhaps a 0 that was not left out (``+81 (0)90``, ``+81090``), then ten digits for a mobile or IP phone number
# (050 to 090), else nine, or ten where nine would end inside a run of digits. The regex counts them itself: the encoded
# separators contain digits, and a digit behind the number ("... 2 people") must not spoil the count.
_PHONE_81 = re.compile(
    rf"{_PLUS}(?:[\s+]|%(?:25)?20)?81(?:{_GAP}|{_PAREN}){{0,3}}(?:0(?:{_GAP}|{_PAREN}){{0,2}})?"
    rf"(?:[5-9]{_BETWEEN}0(?:{_BETWEEN}\d){{8}}|[1-9](?:{_BETWEEN}\d){{8,9}}?)(?!\d)"
)

# 個人番号 (My Number): 12 digits, the last one a check digit; written plain, with spaces or with hyphens. About 1 in 11
# arbitrary 12-digit strings passes the check, so a 12-digit id (an AWS account id, an order number) is sometimes masked.
_MY_NUMBER = re.compile(
    rf"\d(?<![{_WORD}\-./+]\d)(?<!\d[ -]\d)\d{{3}}({_SEP}?)\d{{4}}\1\d{{4}}(?![{_WORD}])(?![ -]?\d)"
)


def my_number_ok(digits: str) -> bool:
    """Check digit of a 12-digit 個人番号.

    TODO(verify): the formula is written from memory of the 施行規則 (not checked against the primary source). Digits
    are numbered P1..P11 from the right *excluding* the check digit (P1 is the digit next to it). Qn = n + 1 for
    n = 1..6 and n - 5 for n = 7..11. With S = sum(Pn * Qn) the check digit is 0 when S mod 11 <= 1, else 11 - S mod 11.
    """
    if len(digits) != 12 or not digits.isascii() or not digits.isdigit():
        return False
    total = 0
    for n in range(1, 12):
        p = ord(digits[11 - n]) - 48
        q = n + 1 if n <= 6 else n - 5
        total += p * q
    rem = total % 11
    return ord(digits[11]) - 48 == (0 if rem <= 1 else 11 - rem)


def phone_ok(text: str) -> bool:
    """A phone-shaped match counts when its digit count is right: 11 for 050 / 060 / 070 / 080 / 090, 10 for the rest."""
    digits = re.sub(r"\D", "", text)
    head = digits[:3]  # ten digits that begin with 060 are read as area code 06
    return (len(digits) == 11 and head in _MOBILE_PREFIXES) or (
        len(digits) == 10 and (head not in _MOBILE_PREFIXES or head == "060")
    )


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)  # also of a full-width digit
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# --- what of a match is replaced ----------------------------------------------------------------------------------
# A rule says which part of a match goes; None when nothing does. The checks (Luhn, check digits, digit counts, prose) only
# ever take matches away.

type _Part = tuple[int, int] | None


def _whole(m: re.Match[str]) -> _Part:
    return m.span()


def _is_escaped(text: str, at: int) -> bool:
    """Whether the backslash in front of ``at`` belongs to the character there (and not to another backslash)."""
    start = at
    while start and text[start - 1] == "\\":
        start -= 1
    return (at - start) % 2 == 1


# What stands behind the backslash in the escapes of JSON and of a log line, as far as it can be mistaken for text.
_ESCAPE = re.compile(r"u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[bfnrt]")


def _address(m: re.Match[str]) -> _Part:
    """The address without the escape in front of it, whose letters and digits look like a part of it (``\\ntaro@...``).

    With half an escape gone the text around the address is no JSON any more, and the detectors cannot read it as such. (The
    price: in ``C:\\Users\\taro@example.com``, written with single backslashes, the "t" stays.)
    """
    escape = _ESCAPE.match(m.string, m.start()) if _is_escaped(m.string, m.start()) else None
    rest = m.re.match(m.string, escape.end()) if escape else m
    return rest.span() if rest else None  # ``\\n@example.com`` is none


def _card(m: re.Match[str]) -> _Part:
    digits = re.sub(r"\D", "", m.group(0))
    return m.span() if 13 <= len(digits) <= 19 and _luhn_ok(digits) else None


def _phone(m: re.Match[str]) -> _Part:
    return m.span() if phone_ok(m.group(0)) else None


def _my_number(m: re.Match[str]) -> _Part:
    return m.span() if my_number_ok(re.sub(r"\D", "", m.group(0))) else None


def _credentials(m: re.Match[str]) -> _Part:
    return m.start(2), m.end(3)


def _is_prose(m: re.Match[str]) -> bool:
    """True for ``<word> password: <function word>`` inside a sentence (see the prose guard above)."""
    if m.group("raw") not in _PROSE_VALUES or _PROSE_KEY_TAIL.search(m.group("pre")) is None:
        return False
    end = m.start("pre")
    return _PROSE_WORD_BEFORE.search(m.string, max(0, end - _PROSE_LOOK_BACK), end) is not None


def _secret(m: re.Match[str]) -> _Part:
    """The value after ``token=`` / ``password:`` ... without its quotes.

    A quoted value (``"password": "correct horse battery staple"``, ``password='a b c'``) goes as a whole (#36). Values
    shorter than 3 characters are left alone, quoted or not.
    """
    value = "raw" if m.group("raw") is not None else "dq" if m.group("dq") is not None else "sq"
    if len(m.group(value)) < 3 or (value == "raw" and _is_prose(m)):
        return None
    start, end = m.span(value)
    if value == "raw" and m.string.startswith('"', end) and _is_escaped(m.string, end):
        # ``"curl -d \\"password=abc\\" ..."`` in JSON, and three of them in JSON inside JSON: they belong to the quote.
        end = start + len(m.group(value).rstrip("\\"))
    return (start, end) if start < end else None


# --- the rules ----------------------------------------------------------------------------------------------------


class _Rule(NamedTuple):
    tag: str
    pattern: re.Pattern[str]
    # Every match holds one of these, so the text is searched for them first: that takes a fraction of the time. None for the
    # long numbers, which have a search of their own (``_LONG_NUMBER``).
    needles: tuple[str, ...]
    part: Callable[[re.Match[str]], _Part] = _whole
    shown: str = ""  # "[REDACTED:<shown>]", the tag by default
    switch: str = ""  # the setting that turns the rule off
    any_case: bool = False  # the needles are looked for in lower case
    # The search goes on behind the first character of a match, not behind its last: in ``05:16:06 090 1234 5678`` the
    # first candidate is ``06 090 1234``.
    again: bool = False


# In this order, each on what the ones before it have left. It matters: cards come before My Number (the first 12 digits of a
# spaced 16-digit card can pass its check and would leave the last four in clear), addresses before phone numbers
# (``09012345678@example.ne.jp`` is one address), and ``+81`` before the domestic form, which would leave the "+81" of
# ``+81 090-...`` behind.
_SECRETS: tuple[_Rule, ...] = (
    # A key cut by truncation (the Gate keeps 4096 bytes of a body, triage 512 characters) has no END line: from BEGIN to
    # the end of the string is masked then (#36). Linear: one match per BEGIN, which consumes up to the END line or to
    # the end of the text, so a later BEGIN can only start after it.
    _Rule(
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----(?:.*?-----END [A-Z ]{0,40}PRIVATE KEY-----|.*\Z)", re.S
        ),
        ("PRIVATE KEY-----",),
    ),
    _Rule(
        "jwt",
        re.compile(_B + r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}" + _END),
        ("eyJ",),
    ),
    _Rule("anthropic_key", re.compile(_B + r"sk-ant-[A-Za-z0-9_-]{16,}" + _END), ("sk-ant-",)),
    _Rule("openai_key", re.compile(_B + r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}" + _END), ("sk-",)),
    _Rule("aws_access_key", re.compile(_B + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + _END), ("AKIA", "ASIA")),
    _Rule(
        "github_token",
        re.compile(_B + r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}" + _END),
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    ),
    # TOKIWA's own API tokens (auth.security.generate_api_token: "tkw_" + 43 URL-safe characters, which may end in
    # "-", so no trailing \b). Issue #214: log lines, event bodies and Copilot input carried them in clear. The
    # 10-character display prefix the UI shows (tkw_ + 6) is too short to match and stays readable.
    _Rule("tokiwa_token", re.compile(r"(?<![A-Za-z0-9])tkw_[A-Za-z0-9_-]{20,}"), ("tkw_",)),
    _Rule("slack_token", re.compile(_B + r"xox[abprs]-[A-Za-z0-9-]{10,}" + _END), ("xox",)),
    _Rule("google_api_key", re.compile(_B + r"AIza[0-9A-Za-z_-]{35}" + _END), ("AIza",)),
    _Rule(
        "bearer", re.compile(r"(?i)" + _B + r"bearer\s+[A-Za-z0-9._~+/=-]{12,}"), ("bearer",), any_case=True
    ),
    _Rule("basic_auth", re.compile(r"(?i)" + _B + r"basic\s+[A-Za-z0-9+/=]{12,}"), ("basic",), any_case=True),
    _Rule("secret_param", _SECRET_PARAM, _KEYWORD_STARTS, _secret, shown="secret", any_case=True),
    _Rule("url_credentials", _URL_CREDENTIALS, ("://",), _credentials, shown="cred"),
)
_CARDS: tuple[_Rule, ...] = (
    _Rule("card", _CARD, (), _card),
    _Rule("card_groups", _CARD_GROUPS, (), _card, shown="card", again=True),
    _Rule("card_dot", _CARD_DOT, (), _card, shown="card"),
)
_CONTACTS: tuple[_Rule, ...] = (
    _Rule("email", _EMAIL, ("@", "%40", "%2540", "＠", "﹫"), _address, switch="mask_emails"),
    _Rule("phone_81", _PHONE_81, ("81",), shown="phone", switch="mask_phones"),
    _Rule("phone_jp", _PHONE, ("0",), _phone, shown="phone", switch="mask_phones", again=True),
    _Rule("my_number", _MY_NUMBER, (), _my_number, switch="mask_my_number"),
    _Rule("ipv4", _IPV4, (".",), shown="ip", switch="mask_ips"),
)
_RULES = (_SECRETS, _CARDS, _CONTACTS)
# For the guarantee test of the honeytoken / AI-canary formats (a decoy value must survive all of them).
ALL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (rule.tag, rule.pattern) for group in _RULES for rule in group
]

# In decoded text a value can be told from what stands around it, so four rules make do with less there and leave the rest to the
# detectors.
KEY_TEXT = r"[A-Za-z0-9+/=\s:,-]"  # base64 lines, and headers such as "DEK-Info: AES-256-CBC,0A1B..."
_URL_ENDS = rf"/\s@?#&\"'<>\\{MARKS}"  # what has to be encoded in a user name or a password, so it is a separator there
_IN_DECODED = {
    # not to the END line or the end of the text whatever comes in between, but as far as a key can go
    "private_key": re.compile(
        rf"-----BEGIN [A-Z ]{{0,40}}PRIVATE KEY-----(?:{KEY_TEXT}*?-----END [A-Z ]{{0,40}}PRIVATE KEY-----|{KEY_TEXT}*)"
    ),
    # not to the closing quote if the field of the form or the string ends before it
    "secret_param": _secret_param(rf"\r\n{MARKS}"),
    "url_credentials": _url_credentials(f"[^:{_URL_ENDS}]", f"[^{_URL_ENDS}]"),
    # Without ``%40`` and without the escapes in front of it: the next layer shows what they stand for. Only a link in which the
    # "+" was forgotten (``email=taro+shop%40example.com``) would read "taro shop@..." there. Where a single byte that is no UTF-8
    # comes first, the "%" was none of an escape (``LIKE '%adam@example.com'``): its letters are the address.
    "email": re.compile(
        rf"(?:(?<!%(?=[0-9A-Fa-f]{{2}}))(?<!%[0-9A-Fa-f](?=[0-9A-Fa-f]))"
        rf"(?:[{_LOCAL}]{{1,64}}[@＠﹫]|(?<==)[A-Za-z0-9._-]{{1,64}}\+[A-Za-z0-9._-]{{1,64}}%40)"
        rf"|(?<![\udc80-\udcff])[\udc80-\udcff][{_LOCAL}]{{0,63}}[@＠﹫]){_DOMAIN}"
    ),
}


# An escape in front of a number. Of the control characters only a tab and the ends of a line are ever written like this.
_PERCENT = re.compile(rf"%(?:25)*(?:0[9ADad]|[2-9A-Fa-f][0-9A-Fa-f]){_SEP}?")


def _behind_escape(part_of: Callable[[re.Match[str]], _Part]) -> Callable[[re.Match[str]], _Part]:
    """The number without the escape in front of it, whose digits look like its first ones (``%221234567890123%22``).

    As in ``_address``: the escape stays whole. (The price: behind a "%" that is none, as in ``LIKE '%09012345678'``, the first
    two digits stay.)
    """

    def part(m: re.Match[str]) -> _Part:
        found = part_of(m)
        escape = _PERCENT.match(m.string, m.start() - 1) if found and m.start() else None
        return (escape.end(), m.end()) if escape and escape.end() < m.end() else found

    return part


def _rules_with(*tags: str) -> tuple[tuple[_Rule, ...], ...]:
    """``_RULES`` for a text whose layers are looked at as well, with the narrower patterns for ``tags``."""

    def narrow(rule: _Rule) -> _Rule:
        if rule.part in (_card, _phone, _my_number) or rule.tag == "ipv4":
            rule = rule._replace(part=_behind_escape(rule.part))
        return rule._replace(pattern=_IN_DECODED[rule.tag]) if rule.tag in tags else rule

    return tuple(tuple(map(narrow, group)) for group in _RULES)


_DECODED_RULES = _rules_with(*_IN_DECODED)
# For the text as it stands: the next layer shows where an encoded address begins, which the e-mail rule for encoded text can only
# guess.
_TOP_RULES = _rules_with("email")


# --- applying them ------------------------------------------------------------------------------------------------

type _Span = tuple[int, int, str]  # start, end, what is shown instead


class _Ranges:
    """Stretches of a text, to look up others in (a step per question, however many there are)."""

    __slots__ = ("_ends", "_starts")

    def __init__(self, ranges: Iterable[tuple[int, int]]) -> None:
        self._starts: list[int] = []
        self._ends: list[int] = []
        for start, end in sorted(ranges):
            if self._ends and start <= self._ends[-1]:
                self._ends[-1] = max(end, self._ends[-1])
            else:
                self._starts.append(start)
                self._ends.append(end)

    def hold(self, start: int, end: int) -> bool:
        i = bisect_right(self._starts, start) - 1
        return i >= 0 and end <= self._ends[i]

    def touch(self, start: int, end: int) -> bool:
        i = bisect_left(self._starts, end) - 1
        return i >= 0 and start < self._ends[i]

    def outside(self, start: int, end: int) -> Iterator[tuple[int, int]]:
        """The parts of a stretch that lie in none of these."""
        i = bisect_right(self._ends, start)
        while i < len(self._starts) and self._starts[i] < end:
            if start < self._starts[i]:
                yield start, self._starts[i]
            start = self._ends[i]
            i += 1
        if start < end:
            yield start, end


def _joined(spans: list[_Span]) -> list[_Span]:
    """In order, and overlapping spans as one that shows what the longest of them shows (the last one listed on a tie)."""
    out: list[_Span] = []
    longest = 0
    for start, end, shown in sorted(spans, key=lambda s: s[0]):
        if out and start < out[-1][1]:
            if end - start >= longest:
                longest = end - start
            else:
                shown = out[-1][2]
            out[-1] = (out[-1][0], max(end, out[-1][1]), shown)
        else:
            out.append((start, end, shown))
            longest = end - start
    return out


def _render(text: str, spans: list[_Span]) -> str:
    if not spans:
        return text
    parts, at = [], 0
    for start, end, shown in spans:
        parts += [text[at:start], shown]
        at = end
    return "".join([*parts, text[at:]])


def _lower(text: str) -> str:
    """``text`` in lower case, every character where it was, with the few letters ``(?i)`` also takes for i, k and s."""
    if text.isascii():
        return text.lower()
    return text.replace("\u0130", "i").lower().replace("\u0131", "i").replace("\u017f", "s")


class _Work:
    """A text while the rules go over it: what it looks like by now, and which pieces of it were replaced."""

    __slots__ = ("_long", "_low", "now", "source", "spans")

    def __init__(self, source: str, now: str | None = None, spans: list[_Span] | None = None) -> None:
        self.source = source
        self.now = source if now is None else now
        self.spans: list[_Span] = spans or []
        self._low: str | None = None
        self._long: bool | None = None

    @property
    def low(self) -> str:
        if self._low is None:
            self._low = _lower(self.now)
        return self._low

    @property
    def long(self) -> bool:
        """Is there a number of 12 digits or more? (Replacing something never makes one.)"""
        if self._long is None:
            self._long = _LONG_NUMBER.search(self.now) is not None
        return self._long

    def places(self, parts: list[tuple[int, int]]) -> Iterator[tuple[int, int]]:
        """Where parts of ``now`` stand in ``source``. A piece that was replaced before belongs to a part as a whole."""
        if not self.spans:
            yield from parts
            return
        here, there = [0], [0]  # pieces: unchanged text and replaced text in turn
        for start, end, shown in self.spans:
            here += [here[-1] + start - there[-1]]
            here += [here[-1] + len(shown)]
            there += [start, end]
        for start, end in parts:
            i, j = bisect_right(here, start) - 1, bisect_left(here, end) - 1
            yield (
                there[i] if i % 2 else there[i] + start - here[i],
                there[j + 1] if j % 2 else there[j] + end - here[j],
            )

    def replace(self, parts: list[tuple[int, int]], shown: str) -> None:
        self.spans = _joined([*self.spans, *((a, b, shown) for a, b in self.places(parts))])
        self.now = _render(self.source, self.spans)
        self._low = None


def _secrets(pattern: re.Pattern[str], text: str, low: str) -> Iterator[re.Match[str]]:
    """``pattern.finditer(text)`` for a pattern of ``_secret_param``, tried only where a keyword begins."""
    at = {start: low.find(start) for start in _KEYWORD_STARTS}
    end = 0
    while True:
        at = {start: i if i >= end else low.find(start, end) for start, i in at.items() if i >= 0}
        at = {start: i for start, i in at.items() if i >= 0}
        if not at:
            return
        i = min(at.values())
        m = pattern.match(text, i)
        if m:
            yield m
        end = m.end() if m else i + 1


def _no_attacks(
    found: list[tuple[re.Match[str], tuple[int, int]]],
    work: _Work,
    kept: list[tuple[int, int]],
    judged: Callable[[int, int], bool] | None,
) -> list[tuple[re.Match[str], tuple[int, int]]]:
    """The values after ``token=`` / ``password:`` ... without the attack payloads, which stay (ADR-0007 B, #20).

    If the key name alone decided, ``token:<payload>`` would hide any payload from every detector. A value that the
    shared classifier (:mod:`tokiwa.payload_shapes`) recognises as SQLi / XSS / command injection / ... is not a
    secret anyone uses, so it stays visible and the detectors see it. The classifier gets the quotes, too: a SQLi
    payload inside them stays visible. Header values masked by name (Cookie, Authorization, X-Api-Key) never go through
    here. Residual risk: a real secret that happens to look like an attack (``x' or 'a``) is stored in clear.
    """
    out = []
    for (m, part), place in zip(found, work.places([part for _, part in found]), strict=True):
        if judged is not None and judged(*place):
            continue
        attack = payload_shapes.classify(m.group(0))
        if not attack and judged is not None and m.group("raw") is None:
            # Decoded: without the quotes, too. A command counts at the end of a text, not in front of a quote.
            attack = payload_shapes.classify(m.string[slice(*part)])
        if attack:
            kept.append(place)
        else:
            out.append((m, part))
    return out


def _overlapping(pattern: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
    """``pattern.finditer(text)``, but a match may begin inside the one before it."""
    at = 0
    while m := pattern.search(text, at):
        yield m
        at = m.start() + 1


def _apply(
    rules: tuple[_Rule, ...],
    work: _Work,
    cfg: RedactionSettings,
    kept: list[tuple[int, int]],
    judged: Callable[[int, int], bool] | None = None,
) -> None:
    """One rule after the other, each on what the ones before it have left. ``kept``, ``judged``: see ``_find``."""
    hay = work.now
    for tag, pattern, needles, part_of, shown, switch, any_case, again in rules:
        if switch and not getattr(cfg, switch):
            continue
        if needles:
            for needle in needles:
                if needle in (work.low if any_case else hay):
                    break
            else:
                continue
        elif not work.long:
            continue
        if tag == "secret_param":
            matches = _secrets(pattern, hay, work.low)
        else:
            matches = _overlapping(pattern, hay) if again else pattern.finditer(hay)
        parts = [(m, part) for m in matches if (part := part_of(m)) is not None]
        if tag == "secret_param" and parts:
            parts = _no_attacks(parts, work, kept, judged)
        if parts:
            work.replace([part for _, part in parts], f"[REDACTED:{shown or tag}]")
            hay = work.now


def _find(
    text: str,
    rules: tuple[tuple[_Rule, ...], ...],
    cfg: RedactionSettings,
    kept: list[tuple[int, int]],
    judged: Callable[[int, int], bool] | None = None,
) -> list[_Span]:
    """What the rules replace in ``text``. ``kept`` gets the values that stay because they are attack-shaped.

    ``judged`` is given for decoded text: whether a value after ``token=`` ... was found and judged before, in the text it
    was made from.
    """
    secrets, cards, contacts = rules
    work = _Work(text)
    _apply(secrets, work, cfg, kept, judged)
    now, spans = work.now, work.spans
    _apply(cards, work, cfg, kept)
    no_card = work.spans is spans
    _apply(contacts, work, cfg, kept)
    if no_card:
        return work.spans
    # Numbers stand side by side, and one run of digits in ten passes the check of a card number by chance. It must not hide
    # the phone number it holds the first digits of, so every rule also looks at the text as it was before the cards went.
    found = []
    for rule in (*cards, *contacts):
        alone = _Work(text, now, spans)
        _apply((rule,), alone, cfg, kept)
        found += alone.spans
    return _joined([*found, *work.spans])


# --- encoded text -------------------------------------------------------------------------------------------------

# A text, and where its characters stand in the one it was made from.
type _View = tuple[str, Callable[[int], int]]

# Full-width letters, digits, signs and the blank as their ASCII twins (what NFKC does, but one character for one: offsets stay).
_FULL_WIDTH = re.compile("[！-～]")
_FOLD = {c: c - 0xFEE0 for c in range(0xFF01, 0xFF5F)} | {0x3000: 0x20}


def _views(text: str, backslashes: bool = True) -> Iterator[_View]:
    """``text`` with its escaping undone, layer by layer, and the last one with its full-width characters folded."""
    view: _View = text, int
    for layer in peel(text, backslashes):
        view = layer.text, layer.origin
        yield view
    if not view[0].isascii() and _FULL_WIDTH.search(view[0]):
        yield view[0].translate(_FOLD), view[1]


def _attacks(text: str, done: list[_Span]) -> _Ranges:
    """What reads like an attack in ``text`` with ``done`` masked, as it stands or in one of its views."""
    work = _Work(text, _render(text, done), done)
    found = payload_shapes.places(work.now)
    views = [*_views(work.now)]
    if "\\" in work.now:  # for ``payload_shapes.classify`` a backslash is just a character
        views += _views(work.now, backslashes=False)
    for view, origin in views:
        places = payload_shapes.places(unmarked(view))
        found += [(origin(start), origin(end)) for start, end in places]
    return _Ranges(work.places(found))


def _find_encoded(
    text: str, cfg: RedactionSettings, kept: list[tuple[int, int]], done: list[_Span]
) -> list[_Span]:
    """What the rules find in ``text`` once its escaping is undone, layer by layer, as spans of ``text``.

    ``done`` and ``kept``: what they replace in the text as it stands, and the values they leave to the detectors.
    What overlaps an attack that can be read with only these masked stays as it is, whichever rule found it: decoding must
    not take from the detectors what they could see before.
    """
    found: list[_Span] = []

    def look(view: str, origin: Callable[[int], int]) -> None:
        before = _Ranges([*kept, *(span[:2] for span in (*done, *found))])
        values: list[tuple[int, int]] = []
        spans = _find(
            view, _DECODED_RULES, cfg, values, lambda start, end: before.hold(origin(start), origin(end))
        )
        found.extend((origin(start), origin(end), shown) for start, end, shown in spans)
        kept.extend((origin(start), origin(end)) for start, end in values)

    for view, origin in _views(text):
        look(view, origin)
    old = _Ranges(span[:2] for span in done)
    new = [span for span in found if not old.hold(*span[:2])]
    if not new:
        return new
    values, attacks = _Ranges(kept), _attacks(text, done)
    return [
        (*part, shown)
        for start, end, shown in new
        if shown != "[REDACTED:secret]" or not values.touch(start, end)
        for part in attacks.outside(start, end)
    ]


def redact_text(text: str | None, settings: RedactionSettings | None = None) -> str | None:
    if text is None:
        return None
    cfg = settings or get_settings().llm.redaction
    if not cfg.enabled:
        return text[: cfg.max_field_chars] if cfg.max_field_chars else text
    kept: list[tuple[int, int]] = []
    spans = _find(text, _TOP_RULES if cfg.match_encoded else _RULES, cfg, kept)
    if cfg.match_encoded:
        spans = _joined([*_find_encoded(text, cfg, kept, spans), *spans])
    out = _render(text, spans)
    if cfg.max_field_chars and len(out) > cfg.max_field_chars:
        out = out[: cfg.max_field_chars] + f"...[truncated {len(out) - cfg.max_field_chars} chars]"
    return out


def redact_headers(headers: dict[str, str], settings: RedactionSettings | None = None) -> dict[str, str]:
    cfg = settings or get_settings().llm.redaction
    sensitive = {h.lower() for h in cfg.sensitive_headers}
    result: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if cfg.enabled and lk in sensitive:
            result[lk] = f"[REDACTED:{lk}]"
        else:
            result[lk] = redact_text(v, cfg) or ""
    return result


def _redact_key(key: Any, taken: dict[Any, Any], cfg: RedactionSettings) -> Any:
    """A dict key goes through the same masking as a value (#36): a record keyed by a secret, an address or a phone
    number (``{"taro@example.com": 3}``, ``{"AKIA...": "..."}``) must not carry it into a prompt or a stored copy.

    Only the key text is masked, never the value under a secret-sounding *name*: the keys of TOKIWA's own records
    (``token`` of a deception trip, ``session_id``, token counters) say nothing about what the value is. Two keys that
    mask to the same text stay two entries (``#2``, ``#3`` ...), so no value is lost to a collision.
    """
    if not isinstance(key, str) or not key:
        return key
    masked = redact_text(key, cfg) or key
    if masked == key:
        return key
    candidate, n = masked, 1
    while candidate in taken:
        n += 1
        candidate = f"{masked}#{n}"
    return candidate


def redact_obj(obj: Any, settings: RedactionSettings | None = None, _depth: int = 0) -> Any:
    """Recursively redact strings inside dict/list structures (e.g. ``Event.model_dump()``)."""
    cfg = settings or get_settings().llm.redaction
    if _depth > 12:
        return "[REDACTED:depth]"
    if isinstance(obj, str):
        return redact_text(obj, cfg)
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            key = _redact_key(k, out, cfg)
            if k == "headers" and isinstance(v, dict):
                out[key] = redact_headers({str(a): str(b) for a, b in v.items()}, cfg)
            else:
                out[key] = redact_obj(v, cfg, _depth + 1)
        return out
    if isinstance(obj, list | tuple):
        return [redact_obj(v, cfg, _depth + 1) for v in obj]
    return obj
