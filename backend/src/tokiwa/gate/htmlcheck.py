"""What HTML a policy may put in front of visitors (audit #139): an allowlist, checked by the Gate itself.

``GatePolicy.html_injection`` is inserted into *every* HTML page of the protected site and ``DecoyRoute.body`` is served
on the site's own origin. Whoever controls the policy (an interceptor, a server bug, an over-trusting template) would
otherwise get script execution for all visitors. Signing the policy (:mod:`tokiwa.policy_signing`) protects the path;
this protects against the content, whatever its source, so the Gate does not rely on a single control.

Design - why a strict tokenizer instead of "parse with html.parser and look for bad tags":

- The risk is *parser differential*: Python's parser and a browser disagree on what some odd markup means
  (``<scr<script>ipt>``, ``<a/onclick=...>``, a comment ending in ``--!>``, an attribute without quotes). So the checker
  accepts only a small, regular subset and rejects *anything else it cannot tokenise* - an unknown construct is an
  error, not something to guess about. Quoted attributes only; no ``<`` or ``>`` inside attribute values; HTML
  whitespace only (not Unicode spaces); comments without ``<``, ``>`` or ``--`` in them.
- Tags and attributes are allowlisted per profile; anything else (``script``, ``iframe``, ``object``, ``embed``,
  ``base``, ``link``, ``style``, ``svg``, ``math``, ``meta http-equiv``, every ``on*`` attribute, ``id`` / ``name`` on
  snippets - DOM clobbering ...) is simply not on the list.
- URLs (``href`` / ``action``) are allowed only as same-site paths: after entity decoding they must start with ``/``
  (not ``//`` or ``/\\``) or ``#`` and contain no whitespace / control characters / backslash, so ``javascript:``,
  ``java&#9;script:``, ``data:`` and ``//evil.example`` never need to be recognised one by one.
- ``style`` is allowed only as ``display:none`` (optionally ``!important``) - exactly what the server's hidden canary
  emits - so there is no ``url()`` / ``expression()`` / ``@import`` to reason about.

Two profiles: ``snippet`` (the inserted canary: inline elements, no document structure) and ``page`` (decoy pages: adds
``html`` / ``head`` / ``body`` / ``meta`` and the fake login ``form`` with same-site ``action``). The whole thing runs once
per installed policy, not per request.
"""

from __future__ import annotations

import html
import re
from functools import lru_cache
from typing import Literal

Profile = Literal["snippet", "page"]

MAX_SNIPPET_CHARS = 32 * 1024
MAX_PAGE_CHARS = 512 * 1024
MAX_TAGS = 20_000

_VOID = frozenset({"br", "hr", "meta", "input"})
# End tags that HTML lets a page leave out; the checker pops them when an enclosing element closes.
_OPTIONAL_END = frozenset({"p", "li", "td", "th", "tr", "thead", "tbody", "dt", "dd"})

_INLINE = frozenset(
    {"div", "span", "p", "a", "br", "hr", "em", "strong", "b", "i", "u", "small", "code", "pre", "blockquote"}
    | {"ul", "ol", "li", "section", "article", "aside", "nav", "header", "footer", "main"}
    | {"h1", "h2", "h3", "h4", "h5", "h6", "table", "thead", "tbody", "tr", "th", "td", "dl", "dt", "dd"}
)
_PAGE_ONLY = frozenset({"html", "head", "body", "title", "meta", "form", "label", "input", "button"})
_TAGS: dict[Profile, frozenset[str]] = {"snippet": _INLINE, "page": _INLINE | _PAGE_ONLY}

_GLOBAL_ATTRS = frozenset(
    {"hidden", "aria-hidden", "aria-label", "role", "style", "title", "lang", "dir", "class"}
)
_TAG_ATTRS: dict[str, frozenset[str]] = {
    "a": frozenset({"href", "rel", "tabindex"}),
    "html": frozenset({"lang"}),
    "meta": frozenset({"charset", "name", "content"}),
    "form": frozenset({"method", "action", "autocomplete"}),
    "label": frozenset({"for"}),
    "input": frozenset({"name", "type", "value", "placeholder", "autocomplete", "required", "for"}),
    "button": frozenset({"type", "name"}),
}
# Attributes of the page profile that are not allowed on a snippet (form controls need ``name`` etc.).
_PAGE_ONLY_ATTRS = frozenset(
    {
        "class",
        "charset",
        "name",
        "content",
        "method",
        "action",
        "autocomplete",
        "for",
        "type",
        "value",
        "placeholder",
        "required",
    }
)

_HTML_WS = " \t\n\r\f"
_TOKEN = re.compile(
    r"""
    <!--(?P<comment>.*?)-->
  | <!doctype[ \t\n\r\f]+html[ \t\n\r\f]*>
  | <(?P<close>/)?(?P<tag>[A-Za-z][A-Za-z0-9]*)
        (?P<attrs>(?:[ \t\n\r\f]+[^\s"'<>/=\x00-\x1f\x7f]+(?:[ \t\n\r\f]*=[ \t\n\r\f]*(?:"[^"<>]*"|'[^'<>]*'))?)*)
        [ \t\n\r\f]*(?P<selfclose>/)?>
  | (?P<text>[^<]+)
    """,
    re.VERBOSE | re.DOTALL | re.IGNORECASE,
)
_ATTR = re.compile(
    r"""[ \t\n\r\f]+(?P<name>[^\s"'<>/=\x00-\x1f\x7f]+)(?:[ \t\n\r\f]*=[ \t\n\r\f]*(?:"(?P<dq>[^"<>]*)"|'(?P<sq>[^'<>]*)'))?""",
    re.VERBOSE,
)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")
_SAME_SITE_URL = re.compile(r"(?:/(?![/\\])|#)[^\s\\\x00-\x1f\x7f]*")
_TOKEN_VALUE = re.compile(r"[A-Za-z0-9 _.\-]{0,64}")
_INPUT_TYPES = frozenset(
    {
        "text",
        "password",
        "hidden",
        "email",
        "submit",
        "checkbox",
        "radio",
        "search",
        "tel",
        "url",
        "number",
        "button",
    }
)
_STYLE_OK = frozenset({"display:none", "display:none!important"})


def same_site_url(value: str) -> bool:
    """A path on this site (``/x``, ``/x?q=1``, ``#frag``): the only URLs a policy may link to."""
    return bool(_SAME_SITE_URL.fullmatch(html.unescape(value)))


def _attr_problem(tag: str, name: str, value: str | None, profile: Profile) -> str | None:
    allowed = _GLOBAL_ATTRS | _TAG_ATTRS.get(tag, frozenset())
    if name not in allowed or (profile == "snippet" and name in _PAGE_ONLY_ATTRS):
        return f"attribute:{name}"
    v = html.unescape(value) if value is not None else ""
    if _CONTROL.search(v):
        return f"attribute:{name}:control_character"
    if name in ("href", "action"):
        return None if same_site_url(v) else f"attribute:{name}:not_a_same_site_path"
    if name == "style":
        return (
            None
            if re.sub(r"[ \t\n\r\f;]", "", v).lower() in _STYLE_OK
            else "attribute:style:not_display_none"
        )
    if name == "hidden":
        return None if v.lower() in ("", "hidden") else "attribute:hidden:value"
    if name == "aria-hidden":
        return None if v.lower() in ("true", "false") else "attribute:aria-hidden:value"
    if name in ("role", "rel"):
        return None if re.fullmatch(r"[a-z ]{0,64}", v) else f"attribute:{name}:value"
    if name == "tabindex":
        return None if re.fullmatch(r"-?[0-9]{1,3}", v) else "attribute:tabindex:value"
    if name == "lang":
        return None if re.fullmatch(r"[A-Za-z0-9-]{1,16}", v) else "attribute:lang:value"
    if name == "dir":
        return None if v.lower() in ("ltr", "rtl", "auto") else "attribute:dir:value"
    if name == "method":
        return None if v.lower() in ("get", "post") else "attribute:method:value"
    if name == "type" and tag == "input":
        return None if v.lower() in _INPUT_TYPES else "attribute:type:value"
    if name == "type" and tag == "button":
        return None if v.lower() in ("submit", "button", "reset") else "attribute:type:value"
    if name == "charset":
        return None if re.fullmatch(r"[A-Za-z0-9_-]{1,20}", v) else "attribute:charset:value"
    if name == "class":
        return None if _TOKEN_VALUE.fullmatch(v) else "attribute:class:value"
    if name in ("name", "for", "autocomplete") and tag != "meta":
        return None if _TOKEN_VALUE.fullmatch(v) else f"attribute:{name}:value"
    if name == "name" and tag == "meta":
        return (
            None
            if re.fullmatch(r"(robots|viewport|description|referrer)", v.lower())
            else "attribute:meta_name"
        )
    return None  # title, aria-label, content, value, placeholder, required: plain text (never interpreted as a URL)


@lru_cache(maxsize=1024)
def check_html(text: str, profile: Profile = "snippet") -> str | None:
    """None when ``text`` is inside the allowlist, else a short reason (``tag:script``, ``attribute:onclick`` ...)."""
    limit = MAX_SNIPPET_CHARS if profile == "snippet" else MAX_PAGE_CHARS
    if len(text) > limit:
        return "too_large"
    if _CONTROL.search(text):
        return "control_character"
    tags = _TAGS[profile]
    stack: list[str] = []
    pos, count = 0, 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m is None:
            # A '<' that is not a comment / allowed tag shape: do not guess. Say where, so the operator can find it.
            return "markup:unrecognised:" + ascii(text[pos : pos + 24])
        pos = m.end()
        if m.group("comment") is not None:
            c = m.group("comment")
            if "<" in c or ">" in c or "--" in c or c.startswith(("[", "!")) or c.endswith("-"):
                return "comment:unsafe"  # conditional comments, '--!>' endings, nested markup
            continue
        if m.group("text") is not None:
            continue
        if m.group(0).lower().startswith("<!doctype"):
            if profile != "page" or stack or count:
                return "doctype"
            continue
        tag = m.group("tag").lower()
        if tag not in tags:
            return f"tag:{tag}"
        count += 1
        if count > MAX_TAGS:
            return "too_many_tags"
        if m.group("close"):
            if m.group("attrs").strip() or m.group("selfclose"):
                return "end_tag:attributes"
            if tag in _VOID:
                return f"end_tag:void:{tag}"
            while stack and stack[-1] != tag and stack[-1] in _OPTIONAL_END:
                stack.pop()
            if not stack or stack[-1] != tag:
                return f"end_tag:unbalanced:{tag}"
            stack.pop()
            continue
        seen: set[str] = set()
        for a in _ATTR.finditer(m.group("attrs")):
            name = a.group("name").lower()
            if name in seen:
                return f"attribute:{name}:duplicate"
            seen.add(name)
            value = a.group("dq") if a.group("dq") is not None else a.group("sq")
            if (problem := _attr_problem(tag, name, value, profile)) is not None:
                return problem
        if tag == "meta" and "charset" not in seen and not {"name", "content"} <= seen:
            return "tag:meta:purpose"
        if tag not in _VOID and not m.group("selfclose"):
            stack.append(tag)
        elif m.group("selfclose") and tag not in _VOID:
            return f"tag:{tag}:self_closing"  # <div/> is an open tag in HTML: refuse the ambiguity
    leftover = [t for t in stack if t not in _OPTIONAL_END]
    return f"unclosed:{leftover[-1]}" if leftover else None


# ------------------------------------------------------------------------------------------------ decoy responses
_TEXTUAL_TYPES = frozenset(
    {
        "text/plain",
        "text/markdown",
        "text/csv",
        "text/yaml",
        "text/x-yaml",
        "application/json",
        "application/yaml",
        "application/x-yaml",
        "application/octet-stream",
        "application/sql",
        "application/x-sql",
    }
)
# Headers a decoy may not set: they act on the visitor's browser beyond "this is the page".
_DENIED_DECOY_HEADERS = frozenset(
    {"set-cookie", "set-cookie2", "refresh", "link", "content-location", "clear-site-data"}
)


def media_type(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def decoy_problem(content_type: str, body: str, status_code: int, headers: dict[str, str]) -> str | None:
    """Why a decoy response must not be served (None = fine). Headers are filtered by :func:`safe_decoy_headers`."""
    if _CONTROL.search(content_type) or "\r" in content_type or "\n" in content_type:
        return "content_type:control_character"
    mt = media_type(content_type)
    if mt == "text/html":
        problem = check_html(body, "page")
        if problem is not None:
            return f"html:{problem}"
    elif mt not in _TEXTUAL_TYPES:
        return f"content_type:{mt or 'empty'}"
    if not 200 <= status_code <= 599:
        return f"status:{status_code}"
    if 300 <= status_code < 400:
        location = next((v for k, v in headers.items() if k.strip().lower() == "location"), None)
        if location is None or not same_site_url(location):
            return f"status:{status_code}:location"
    return None


def safe_decoy_headers(headers: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """(headers without the denied ones, names that were dropped). ``Location`` survives only as a same-site path."""
    kept: dict[str, str] = {}
    dropped: list[str] = []
    for name, value in headers.items():
        key = name.strip().lower()
        external_location = key == "location" and not same_site_url(value)
        if key in _DENIED_DECOY_HEADERS or key.startswith("access-control-") or external_location:
            dropped.append(key)
        else:
            kept[name] = value
    return kept, dropped
