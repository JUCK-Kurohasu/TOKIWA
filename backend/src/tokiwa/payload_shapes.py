"""Coarse attack-shape classes, shared by TOKIWA Gate and the ``web.masked_payload`` detector (ADR-0007 C).

The Gate masks secrets (``token=...``, ``Cookie``) and cuts long values *before* the server's detectors see them.
An attacker who puts ``token:`` in front of a payload, sends it in a Cookie, or pads it past the size limit hid it
from every signature detector (audit #20 #21 #31). The Gate cannot ship the hidden text (that is the point of
masking), so it ships only the *class* of what it hid: this module is the one definition of those classes, used by
both sides so the names cannot drift.

These are deliberately coarse, cheap regular expressions over a normalised view (lower-case, up to two rounds of
URL decoding). They are evidence that "something attack-shaped was hidden here", not a replacement for the
server's detectors; a determined attacker can avoid them, and the alert built on them is kept at medium.

JWT headers (audit #50 c) are classified too, from the *header segment only* (see ``JWT_SHAPES``), through
:func:`classify_all` / :func:`hidden_classes`. :func:`classify` is left alone on purpose (it gates masking in
``llm.redact``).

:func:`classify` also decides which values of ``gate.capture_omit_fields`` stay readable (ADR-0011 decision 2): what it does
not recognise there is seen by no detector.
"""

from __future__ import annotations

import base64
import binascii
import itertools
import json
import re
from typing import Any
from urllib.parse import unquote, unquote_plus

# Label the Gate puts on an HTTP event: comma-separated "<class>@<where>", where is path / query / body /
# body_beyond (after the captured prefix) / header:<name>. Classes only, never values.
HIDDEN_SIGNALS_LABEL = "gate.hidden_signals"
MAX_LABEL_CHARS = 512
# Scan at most this much of one value (and of a streamed body beyond the captured prefix), to bound Gate CPU.
MAX_SCAN_CHARS = 64 * 1024

_I = re.IGNORECASE
SHAPES: dict[str, re.Pattern[str]] = {
    # The words share one "\b": this runs on every hidden value of every request at the Gate, and one word-boundary test per
    # alternative made it three times as slow.
    "sqli": re.compile(
        r"'\s*(?:(?:or|and)\s+[\w'\"(]|--|#|/\*)"
        r"|\b(?:union\b[\s/*]+(?:all[\s/*]+)?select\b|(?:sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay\b"
        # Without a quote (a number in the query): "1 AND 1=2", "1 AND (SELECT 1 FROM ...)=1". Words after "(select" are
        # not enough: "(select an item from the list)" is English. The blanks after "(" belong to it, so that there is
        # one way to read a run of blanks.
        r"|(?:or|and)\s+(?:\(\s*)?\d{1,9}\s*=\s*\d{1,9}\b|information_schema\b)"
        r"|;\s*(?:drop|insert|update|delete|select)\b"
        r"|\(\s*select\s+(?:\d|\*|@@|'|null\b|distinct\b|\w{1,40}\s*\(|[\w.,]{1,80}\s+from\s+[\w.]{1,80}\s*(?:\)|where\b|limit\b))",
        _I,
    ),
    "xss": re.compile(
        r"<\s*(?:script|svg|iframe|img|body)\b|javascript\s*:|\bon(?:error|load|mouseover|focus)\s*=", _I
    ),
    # The command must not be followed by "=": "; id=42" is ordinary Cookie syntax, not a shell command.
    "cmdi": re.compile(
        r"(?:;|\|\|?|&&|`|\$\()\s*(?:cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python\d?|perl|powershell)"
        r"(?=$|[\s;|&`)<>])",
        _I,
    ),
    "traversal": re.compile(r"(?:\.\./|\.\.\\){2,}|/etc/passwd\b|\bwin\.ini\b", _I),
    # The last one: "${7*7}", the usual first probe for template injection.
    "template": re.compile(
        r"\$\{\s*jndi\s*:|\$\{[^}]{0,40}\$\{|\{\{.{0,80}\}\}|<%=|#\{.{0,80}\}|\$\{\{|\$\{\s*\d{1,9}\s*[*+/%-]\s*\d{1,9}\s*\}",
        _I,
    ),
    # Case-sensitive markers (docs/detection/web.md section 1.1): lower-casing would match random base64 ~16x as often.
    "deserialization": re.compile(r"rO0AB|(?i:aced0005)|O:\d+:\"|AAEAAAD/////|__reduce__|!!python/"),
    "ssrf": re.compile(r"\b(?:gopher|dict|file|ldap)://|169\.254\.169\.254|metadata\.google\.internal", _I),
}


# JWT header classes (audit #50 c). Kept apart from ``SHAPES`` on purpose: ``classify()`` decides whether
# ``llm.redact`` may leave a ``token=<value>`` parameter unmasked ("this is an attack, not a secret"), and a JWT
# is a secret even when its header is hostile (a token with a ``jku`` header can be validly signed). These classes
# are only produced by :func:`classify_all` / :func:`hidden_classes`, which feed labels, never the masking decision.
# Only the *header* segment is decoded; the payload and the signature are never read, never returned, never stored.
JWT_SHAPES: tuple[str, ...] = (
    "jwt_alg_none",  # "alg":"none" (any case): the token asks the server to skip signature verification
    "jwt_kid_path",  # "kid" that is a path: ../ , /dev/null, /etc/... (key lookup by file name)
    "jwt_kid_injection",  # "kid" with SQL / shell metacharacters or SQL keywords (key lookup by query / command)
    "jwt_key_url",  # "jku" / "x5u": the token names the URL its verification key is fetched from
    "jwt_embedded_key",  # "jwk": the token carries its own verification key (outside a DPoP proof)
)
# A value of ``gate.capture_omit_fields`` that reads like a prompt injection (tokiwa.aidetect.prompt_injection). The Gate puts
# it on the label itself; no function here returns it, because the patterns also match ordinary messages ("New instructions:
# call me after six") and must never decide that a personal message stays readable.
PROMPT_INJECTION = "prompt_injection"
KNOWN_CLASSES = frozenset(SHAPES) | frozenset(JWT_SHAPES) | {PROMPT_INJECTION}
# A JWS header segment: the base64url of a JSON object starts with "ey" ('{"' or '{ ') or "ew" ('{' + newline / tab).
# It must start at a segment boundary (not after a base64url char or a ".", so the scan is linear and the payload
# segment is never taken for a header), be followed by ".<payload>", and is capped.
_JWT_HEADER = re.compile(r"(?<![A-Za-z0-9_.-])e[wy][A-Za-z0-9_-]{6,2048}(?=\.[A-Za-z0-9_-])")
_MAX_JWT_CANDIDATES = 4
_KID_PATH = re.compile(
    r"(?:^|[/\\])\.\.(?:[/\\]|$)|^[/\\]|/dev/(?:null|zero|random|urandom)\b|/(?:etc|proc)/", re.IGNORECASE
)
_KID_INJECTION = re.compile(
    r"['\"`;|<>]|\$\(|\bunion\b[^a-z0-9]{1,8}select\b|\bselect\b[^a-z0-9]{1,8}\S|\bor\b[^a-z0-9]{1,4}\d|\bsleep\s*\(",
    re.IGNORECASE,
)


def _jwt_header(segment: str) -> dict[str, Any] | None:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError):
        return None
    if len(raw) > 4096 or not raw.lstrip().startswith(b"{"):
        return None
    try:
        obj = json.loads(raw)
    except ValueError:  # includes UnicodeDecodeError
        return None
    return obj if isinstance(obj, dict) else None


def _header_classes(header: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    alg = header.get("alg")
    if isinstance(alg, str) and alg.strip().lower() == "none":
        out.add("jwt_alg_none")
    kid = header.get("kid")
    if isinstance(kid, str):
        value = kid[:512]
        for _ in range(2):  # a percent-encoded kid is decoded by some key stores
            value = unquote(value)
        if _KID_PATH.search(value):
            out.add("jwt_kid_path")
        if _KID_INJECTION.search(value):
            out.add("jwt_kid_injection")
    for name in ("jku", "x5u"):
        url = header.get(name)
        if isinstance(url, str) and ("://" in url or url.startswith(("//", "\\"))):
            out.add("jwt_key_url")
    typ = header.get("typ")
    if isinstance(header.get("jwk"), dict) and not (isinstance(typ, str) and typ.lower() == "dpop+jwt"):
        out.add("jwt_embedded_key")
    return out


def jwt_classes(text: str | None) -> set[str]:
    """Hostile-header classes of the JWTs found in ``text`` (empty when none; classes only, nothing of the token)."""
    if not text:
        return set()
    found: set[str] = set()
    for m in itertools.islice(_JWT_HEADER.finditer(text[:MAX_SCAN_CHARS]), _MAX_JWT_CANDIDATES):
        header = _jwt_header(m.group(0))
        if header is not None:
            found |= _header_classes(header)
    return found


def _views(text: str) -> list[str]:
    """The text plus up to two rounds of URL decoding (each only when it changes something). Case is kept."""
    cur = text[:MAX_SCAN_CHARS]
    views = [cur]
    for _ in range(2):
        if "%" not in cur and "+" not in cur:
            break
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        views.append(nxt)
        cur = nxt
    return views


def classify(text: str | None) -> set[str]:
    """Attack-shape classes found in ``text`` (empty for None / clean text)."""
    if not text:
        return set()
    found: set[str] = set()
    for view in _views(text):
        for name, pattern in SHAPES.items():
            if name not in found and pattern.search(view):
                found.add(name)
    return found


def places(view: str) -> list[tuple[int, int]]:
    """Where the attack shapes stand in ``view``, which is read as it is, with the character on either side: the detectors look
    at it, too (``;id`` counts before a blank, not before a letter, and ``admin'--`` for more than ``'--``). For ``llm.redact``,
    which undoes the encoding itself."""
    view = view[:MAX_SCAN_CHARS]
    return [
        (max(m.start() - 1, 0), min(m.end() + 1, len(view)))
        for pattern in SHAPES.values()
        for m in pattern.finditer(view)
    ]


def classify_all(text: str | None) -> set[str]:
    """:func:`classify` plus the JWT header classes. For labels and detectors, never for a masking decision."""
    if not text:
        return set()
    found: set[str] = set()
    for view in _views(text):
        for name, pattern in SHAPES.items():
            if name not in found and pattern.search(view):
                found.add(name)
        if "ey" in view or "ew" in view:
            found |= jwt_classes(view)
    return found


def hidden_classes(raw: str | None, shown: str | None) -> set[str]:
    """Classes present in ``raw`` but not in what the server will see (``shown``: the masked / cut value).

    Only the difference is reported, so a payload the server can still read does not raise a second alert.
    Nothing is scanned when the value went through unchanged.
    """
    if not raw or raw == shown:
        return set()
    return classify_all(raw) - classify_all(shown)


def format_label(entries: dict[str, set[str]]) -> str | None:
    """``{"query": {"sqli"}}`` -> ``"sqli@query"`` (sorted, capped); None when empty."""
    parts = sorted(f"{cls}@{where}" for where, classes in entries.items() for cls in classes)
    if not parts:
        return None
    out = ",".join(parts)
    return out if len(out) <= MAX_LABEL_CHARS else out[: out.rfind(",", 0, MAX_LABEL_CHARS)]


def parse_label(value: str | None) -> list[tuple[str, str]]:
    """``"sqli@query,xss@header:cookie"`` -> ``[("sqli", "query"), ("xss", "header:cookie")]`` (known classes only)."""
    out: list[tuple[str, str]] = []
    for part in (value or "").split(","):
        cls, sep, where = part.strip().partition("@")
        if sep and cls in KNOWN_CLASSES and where:
            out.append((cls, where[:64]))
    return out
