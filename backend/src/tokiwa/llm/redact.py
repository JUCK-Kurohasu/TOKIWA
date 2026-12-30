"""Masking of secrets / PII before storage or LLM submission (NFR: 秘匿).

Applied by: the Gate (before shipping events), ingest normalizers, and every prompt builder via
``tokiwa.llm.prompting``. Patterns err on the side of masking. Masked values keep a short type tag so the LLM
still knows *what* was there (e.g. ``[REDACTED:jwt]``), which matters for triage of credential attacks.
"""

from __future__ import annotations

import re
from typing import Any

from tokiwa import payload_shapes
from tokiwa.config import RedactionSettings, get_settings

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
_KEYWORDS = (
    r"(?:password|passwd|pwd|passphrase|pass|secret|token|api[_-]?key|access[_-]?key|o?auth|session(?:id)?|sessid"
    r"|[th]?otp|cv[vc]2?|(?<!amz-)(?<!amz_)credentials?|phpsessid|jsessionid|connect\.sid|asp\.net_sessionid)"
)
# ``pin`` is a four-letter word that ends ``spin`` / ``opin`` ... and appears in compounds (``map_pin``): it only counts
# as a whole name, so it does NOT go through the shared left-edge rule above (no glued prefix, no camelCase, no
# ``_`` ``-`` ``.`` ``/`` ``[`` in front).
_PIN = r"(?<![A-Za-z0-9_.\-/\[])pin"
_NAME_START = (
    r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z]))|"
    + "|".join(f"(?<={p})" for p in _GLUED_PREFIXES)
    + r")"
)
# After "name<sep>": a double-quoted value (escapes allowed), a single-quoted value, or a plain run (#36). Quoted values
# are masked across spaces. Linear on any input: the character classes of the alternatives are disjoint and the
# repetition is possessive, so there is nothing to backtrack into; a value cut by truncation (no closing quote, a line
# end or the end of the string) is masked to there instead of falling back to "first word only".
_SECRET_PARAM = re.compile(
    r"(?i)(?P<pre>(?:" + _NAME_START + _KEYWORDS + "|" + _PIN + r")[\"']?\s*[=:]\s*)"
    r"(?:\"(?P<dq>(?:[^\"\\\r\n]|\\[^\r\n]|\\)*+)(?:\"|(?=[\r\n])|\Z)"
    r"|'(?P<sq>[^'\r\n]*+)(?:'|(?=[\r\n])|\Z)"
    r"|(?P<raw>[^&\s\"',;}{]{3,}))"
)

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

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # A key cut by truncation (the Gate keeps 4096 bytes of a body, triage 512 characters) has no END line: from BEGIN to
    # the end of the string is masked then (#36). Linear: one match per BEGIN, which consumes up to the END line or to
    # the end of the text, so a later BEGIN can only start after it.
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----(?:.*?-----END [A-Z ]{0,40}PRIVATE KEY-----|.*\Z)", re.S
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    # TOKIWA's own API tokens (auth.security.generate_api_token: "tkw_" + 43 URL-safe characters, which may end in
    # "-", so no trailing \b). Issue #214: log lines, event bodies and Copilot input carried them in clear. The
    # 10-character display prefix the UI shows (tkw_ + 6) is too short to match and stays readable.
    ("tokiwa_token", re.compile(r"(?<![A-Za-z0-9])tkw_[A-Za-z0-9_-]{20,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("basic_auth", re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{12,}")),
    ("secret_param", _SECRET_PARAM),
    # scheme length bounded (#36): "a.a.a.a. ..." made every start position scan to the end of the text (quadratic)
    ("url_credentials", re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,31}://)([^/\s:@]+):([^/\s@]+)@")),
]

# E-mail (#36). The same text is matched, not a decoded copy, so the replaced span is always the span in the original:
# the "@" may be written ``%40`` / ``%2540`` (an address in a URL or a form body), full-width ``＠`` or the small ``﹫``
# (NFKC folds both to "@"), and the local part / domain may use full-width letters and the NFKC-equivalent dots
# ``．`` ``。`` ``｡`` ``﹒``; the domain may be an IDN (any Unicode letter or digit). Every part is bounded, so no input is
# quadratic: the local part is at most 64 characters (RFC 5321), a label 63, 16 labels.
_AT = r"(?:@|%(?:25)?40|＠|﹫)"
_LOCAL = r"[A-Za-z0-9._%+\-０-９Ａ-Ｚａ-ｚ．。｡﹒＋－＿％]{1,64}"
_DOT = r"[.．。｡﹒]"
_LABEL = r"[^\W_](?:[\w\-]{0,61}[^\W_])?"
_TLD = r"(?:xn--[A-Za-z0-9\-]{2,59}|[^\W\d_]{2,24})"
_EMAIL = re.compile(_LOCAL + _AT + r"(?:" + _LABEL + _DOT + r"){1,16}" + _TLD)
_EMAIL_HINT = re.compile(r"@|＠|﹫|%(?:25)?40")  # cheap pre-check: most text holds no address at all
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
# Dots as separators (``4111.1111.1111.1111``): only in groups of four (an IPv4 address has at most 3 digits per part).
_CARD_DOT = re.compile(r"\b\d{4}\.\d{4}\.\d{4}\.\d{1,7}\b")
_DIGIT = re.compile(r"\d")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Japanese phone numbers (#36). TODO(verify): the formats below are written from memory of the number plan (総務省
# 電気通信番号計画), not checked against the primary source: fixed lines are 10 digits starting 0 + area code
# (``03-1234-5678``, ``06-``, ``011-``, ``0123-45-6789``), mobile 070 / 080 / 090 and "IP phone" 050 are 11 digits.
# Toll-free / navi-dial numbers (0120, 0800, 0570) are business lines and are not masked. The ``+81`` form, which has the
# same digits without the leading 0, has a rule of its own below.
# The neighbours matter for the honeytokens and for IDs: a number must not touch a word character ("dbg_0312345678abc"),
# nor ``-`` / ``+`` / ``.`` / ``/`` in front (``/users/0312345678`` is an object id, not a phone), and without any
# separator it must start with ``0`` + a non-zero digit (a ``00`` run is a zero-padded id).
_SEP = r"[-‐‑−－ ]"
_PHONE_L = r"(?<![\w+\-./])"
_PHONE_R = r"(?!\w)(?!-\d)"
_PHONE = re.compile(
    _PHONE_L
    + r"(?:0[1-9]\d{0,3}"
    + _SEP
    + r"\d{1,4}"
    + _SEP
    + r"\d{4}"  # hyphenated / spaced groups
    + r"|\(0[1-9]\d{0,3}\)"
    + _SEP
    + r"?\d{1,4}"
    + _SEP
    + r"?\d{4}"  # (03) 1234-5678
    + r"|0[1-9]\d{8,9})"  # 0312345678 / 09012345678
    + _PHONE_R
)
_MOBILE_PREFIXES = frozenset({"050", "070", "080", "090"})


# The ``+81`` form. It is seldom recorded as it was typed: a form or a query holds ``%2B81+90-1234-5678`` or
# ``%2B81%2090-...``, a URL inside a parameter ``%252B81...``, some JSON writers write ``\u002B81...``, and web server
# logs write non-ASCII characters as ``\xE3\x81...``. So every character around the digits is looked for in all of its
# spellings. As for e-mail, the text itself is matched, not a decoded copy, so the replaced span is always the span in
# the original.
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
_MY_NUMBER = re.compile(r"(?<![\w\-./+])(?<!\d[ -])\d{4}([ -]?)\d{4}\1\d{4}(?!\w)(?![ -]?\d)")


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
    """A phone-shaped match counts when its digit count is right: 11 for 050 / 070 / 080 / 090, 10 for the rest."""
    digits = re.sub(r"\D", "", text)
    return len(digits) == (11 if digits[:3] in _MOBILE_PREFIXES else 10)


# Every regular expression that can change text, for the guarantee test of the honeytoken / AI-canary formats (a decoy
# value must survive all of them). The callbacks (Luhn, check digits, digit counts) only ever remove matches.
ALL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    *_PATTERNS,
    ("email", _EMAIL),
    ("card", _CARD),
    ("card_dot", _CARD_DOT),
    ("phone_jp", _PHONE),
    ("phone_81", _PHONE_81),
    ("my_number", _MY_NUMBER),
    ("ipv4", _IPV4),
]


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_prose(m: re.Match[str]) -> bool:
    """True for ``<word> password: <function word>`` inside a sentence (see the prose guard above)."""
    if m.group("raw") not in _PROSE_VALUES or _PROSE_KEY_TAIL.search(m.group("pre")) is None:
        return False
    end = m.start("pre")
    return _PROSE_WORD_BEFORE.search(m.string, max(0, end - _PROSE_LOOK_BACK), end) is not None


def _mask_secret_param(m: re.Match[str]) -> str:
    """Mask the value after ``token=`` / ``password:`` ... unless the value is an attack payload (ADR-0007 B, #20).

    The key name alone decided before, so ``token:<payload>`` hid any payload from every detector. A value that the
    shared classifier (:mod:`tokiwa.payload_shapes`) recognises as SQLi / XSS / command injection / ... is not a
    secret anyone uses, so it stays visible and the detectors see it. Header values masked by name (Cookie,
    Authorization, X-Api-Key) never go through here. Residual risk: a real secret that happens to look like an
    attack (``x' or 'a``) is stored in clear.

    A quoted value (``"password": "correct horse battery staple"``, ``password='a b c'``) is masked as a whole,
    quotes kept (#36); the classifier then sees the whole quoted span, so a SQLi payload inside the quotes stays
    visible too. Values shorter than 3 characters are left alone, quoted or not.
    """
    pre = m.group("pre")
    if m.group("raw") is not None:
        if _is_prose(m):
            return m.group(0)
        if payload_shapes.classify(
            m.group(0)
        ):  # whole match: the key group may hold the payload's opening quote
            return m.group(0)
        return f"{pre}[REDACTED:secret]"
    quote, name = ('"', "dq") if m.group("dq") is not None else ("'", "sq")
    if len(m.group(name)) < 3 or payload_shapes.classify(m.group(0)):
        return m.group(0)
    closed = m.end(name) < m.end()  # the closing quote is part of the match (not a line end / end of string)
    return f"{pre}{quote}[REDACTED:secret]{quote if closed else ''}"


def redact_text(text: str | None, settings: RedactionSettings | None = None) -> str | None:
    if text is None:
        return None
    cfg = settings or get_settings().llm.redaction
    if not cfg.enabled:
        return text[: cfg.max_field_chars] if cfg.max_field_chars else text
    out = text
    for tag, pat in _PATTERNS:
        if tag == "secret_param":
            out = pat.sub(_mask_secret_param, out)
        elif tag == "url_credentials":
            out = pat.sub(lambda m: f"{m.group(1)}[REDACTED:cred]@", out)
        else:
            out = pat.sub(f"[REDACTED:{tag}]", out)

    def _card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "[REDACTED:card]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else m.group(0)

    # Order matters: cards first (the first 12 digits of a spaced 16-digit card can pass the My Number check and would
    # leave the last four in clear), addresses before phone numbers (``09012345678@example.ne.jp`` is one address).
    out = _CARD.sub(_card, out)
    if "." in out:
        out = _CARD_DOT.sub(_card, out)
    if cfg.mask_emails and _EMAIL_HINT.search(out):
        out = _EMAIL.sub("[REDACTED:email]", out)
    has_digit = _DIGIT.search(out) is not None  # phone / My Number need digits; most prose has none
    if cfg.mask_phones and has_digit:
        if "81" in out:  # before the domestic form, which would leave the "+81" of ``+81 090-...`` behind
            out = _PHONE_81.sub("[REDACTED:phone]", out)
        out = _PHONE.sub(lambda m: "[REDACTED:phone]" if phone_ok(m.group(0)) else m.group(0), out)
    if cfg.mask_my_number and has_digit:
        out = _MY_NUMBER.sub(
            lambda m: "[REDACTED:my_number]" if my_number_ok(re.sub(r"\D", "", m.group(0))) else m.group(0),
            out,
        )
    if cfg.mask_ips:
        out = _IPV4.sub("[REDACTED:ip]", out)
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
