"""Link policy of the Copilot UI: which external domains an answer may link to, and which URLs never may be.

Two server-side pieces back the front-end rule in ``frontend/src/components/common/linkPolicy.ts`` (audit #97 /
issue #237):

1. **URLs that came out of a tool result** (:func:`collect_untrusted_urls` and friends). Tool results are
   telemetry, so an attacker can write them (a request path, a Referer, a body excerpt ...). A prompt-injected
   model can copy such a URL into its answer; even on an allow-listed domain it may be an open redirect or a page
   the attacker controls. The answer reaches the browser as a stream that is rendered while it arrives (a ``text``
   event carries a whole model turn and is drawn at once), and the stored assistant blocks are replayed verbatim to
   the model (thinking-block replay), so rewriting the stored text would neither change what the client already drew
   nor be safe. Instead the server sends the *set of URLs seen in this conversation's tool results* with the answer
   (``text`` / ``done`` events and the conversation detail), and the client turns any link whose normalized URL is
   in that set into plain text with the reason. A re-opened conversation gets the same set, so the rule is the same
   for stored messages.
   The server does not normalize: it hands over every URL-shaped string (raw, plus the forms a renderer would cut it
   to, plus ``host`` + ``path`` pairs joined into a URL - the event brief keeps them in separate fields) and the
   client normalizes both sides with one function, so Python and JS cannot disagree about equivalence.
2. **The allowed domains** (:func:`effective_allowed_domains` ...): ``copilot.link_allowed_domains`` from the
   config, overridable at run time by an admin (settings key ``copilot.link_policy``; the route audit-logs it).
   Format = the one ``notify.allowed_hosts`` uses: ``example.com`` matches that host only, ``.example.com`` the
   domain and every subdomain. No other wildcards.

Where to adjust: ``copilot.block_tool_result_urls`` (turn rule 1 off), ``copilot.link_allowed_domains``,
:data:`MAX_UNTRUSTED_URLS` (when the set is cut the client blocks *every* external link: fail closed),
:data:`TOO_BROAD_SUFFIXES` (what the UI refuses to add).
"""

from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from tokiwa.config import get_settings
from tokiwa.settings_store import get_setting, set_setting
from tokiwa.util import utcnow

SETTINGS_KEY = "copilot.link_policy"
MAX_UNTRUSTED_URLS = 500
MAX_URL_CHARS = 2048
MAX_ALLOWED_DOMAINS = 100

# --------------------------------------------------------------------------------------------------------------
# URLs in tool results
# --------------------------------------------------------------------------------------------------------------

_ENVELOPE_PREFIX = "<untrusted_data"
_URL_RE = re.compile(r"https?://[^\s\"'<>`]+", re.IGNORECASE)
# "host.tld/path" without a scheme (also what is left of "//host/path"): a model can add the scheme itself.
_SCHEMELESS_RE = re.compile(
    r"(?<![\w@.-])((?:[a-z0-9-]+\.)+[a-z]{2,63}(?::\d{1,5})?/[^\s\"'<>`]*)", re.IGNORECASE
)
_TRAILING = ".,;:!?)]}>'\""
_PAREN_CUT = re.compile(r"[()]")
_U_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HOST_OK = re.compile(r"^[A-Za-z0-9.-]+(?::\d{1,5})?$")


@dataclass
class UntrustedUrls:
    """Insertion-ordered, capped set of URL strings. ``truncated`` means some were dropped (client: block all)."""

    urls: dict[str, None] = field(default_factory=dict)
    truncated: bool = False

    def add(self, url: str) -> None:
        if url in self.urls:
            return
        if len(self.urls) >= MAX_UNTRUSTED_URLS:
            self.truncated = True
            return
        self.urls[url] = None

    def as_list(self) -> list[str]:
        return list(self.urls)

    def __len__(self) -> int:
        return len(self.urls)


def _walk(obj: Any, out: UntrustedUrls, depth: int = 0) -> None:
    """Every string of a decoded JSON value, plus ``host`` + ``path`` (+ ``query``) pairs joined into URLs."""
    if depth > 32:
        return
    if isinstance(obj, str):
        _scan(obj, out)
    elif isinstance(obj, dict):
        host, path = obj.get("host"), obj.get("path")
        if isinstance(host, str) and isinstance(path, str) and path.startswith("/") and _HOST_OK.match(host):
            query = obj.get("query")
            q = f"?{query}" if isinstance(query, str) and query else ""
            _add_checked(f"https://{host}{path}{q}", out)
            if q:
                _add_checked(f"https://{host}{path}", out)
        for k, v in obj.items():
            if isinstance(k, str):
                _scan(k, out)
            _walk(v, out, depth + 1)
    elif isinstance(obj, list | tuple):
        for v in obj:
            _walk(v, out, depth + 1)


def _add_checked(url: str, out: UntrustedUrls) -> None:
    if len(url) > MAX_URL_CHARS:
        out.truncated = True  # cutting it would make the client's comparison miss: fail closed
        return
    out.add(url)


def _variants(match: str) -> Iterator[str]:
    """The match itself plus the forms a renderer would cut it to (trailing punctuation, first parenthesis)."""
    yield match
    trimmed = match.rstrip(_TRAILING)
    if trimmed and trimmed != match:
        yield trimmed
    cut = _PAREN_CUT.split(match, maxsplit=1)[0].rstrip(_TRAILING)
    if cut and cut not in (match, trimmed):
        yield cut


def _scan(text: str, out: UntrustedUrls) -> None:
    if "/" not in text:
        return
    for m in _URL_RE.finditer(text):
        for url in _variants(m.group(0)):
            _add_checked(url, out)
    for m in _SCHEMELESS_RE.finditer(text):
        for url in _variants(m.group(1)):
            _add_checked(f"https://{url}", out)


def _scan_content(content: str, out: UntrustedUrls) -> None:
    """One tool-result text: the decoded JSON strings when the envelope parses, else a tolerant decode of the raw
    text (a payload cut by ``fit_json`` is no longer valid JSON). The raw text is scanned too: more is stricter."""
    start = content.find("\n") if content.startswith(_ENVELOPE_PREFIX) else -1
    body = content[start + 1 :] if start >= 0 else content
    end = body.rfind("\n</")
    if end >= 0:
        body = body[:end]
    with contextlib.suppress(ValueError):
        _walk(json.loads(body), out)
    _scan(content, out)
    _scan(_U_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), content).replace("\\/", "/"), out)


def urls_from_tool_content(content: object, into: UntrustedUrls | None = None) -> UntrustedUrls:
    """URLs in one ``tool_result`` content (a string, or a list of text blocks) or any other untrusted text."""
    out = into if into is not None else UntrustedUrls()
    if isinstance(content, list):
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                _scan_content(part["text"], out)
    elif isinstance(content, str):
        _scan_content(content, out)
    return out


def urls_from_blocks(blocks: Iterable[Any], into: UntrustedUrls | None = None) -> UntrustedUrls:
    out = into if into is not None else UntrustedUrls()
    for b in blocks:
        if isinstance(b, dict) and b.get("type") == "tool_result":
            urls_from_tool_content(b.get("content"), out)
    return out


def blocking_enabled() -> bool:
    return get_settings().copilot.block_tool_result_urls


# --------------------------------------------------------------------------------------------------------------
# Allowed domains (config default + admin override)
# --------------------------------------------------------------------------------------------------------------

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Public suffixes / shared hosting where "everything below" belongs to strangers. Not a public-suffix list.
# TODO(verify): there is no PSL in the dependencies; this only stops the obvious mistakes in the UI. The config
# file (copilot.link_allowed_domains) is operator-controlled and not checked against it.
TOO_BROAD_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "com.au", "net.au", "org.au", "co.nz", "com.cn", "com.tw", "co.kr", "co.in", "com.br",
        "github.io", "githubusercontent.com", "gitlab.io", "pages.dev", "workers.dev", "vercel.app",
        "netlify.app", "herokuapp.com", "blogspot.com", "appspot.com", "web.app", "firebaseapp.com",
        "azurewebsites.net", "cloudfront.net", "amazonaws.com", "ngrok.io",
        "ngrok-free.app", "trycloudflare.com", "dropboxusercontent.com",
    }
)  # fmt: skip


class DomainError(ValueError):
    """An entry that cannot be used as an allowed domain; the message names the entry and says why."""


def normalize_domain(raw: str, *, strict: bool = True) -> str:
    """One allowed-domain entry -> lowercase ASCII (punycode) host name, keeping a leading ``.``.

    ``example.com`` = that host only, ``.example.com`` = the domain and every subdomain (as ``notify.allowed_hosts``).
    Refused: schemes, ports, paths, credentials, any ``*``, IP addresses, and (``strict``, the UI path) suffix
    entries that are public suffixes or shared hosting.
    """
    s = (raw or "").strip().lower()
    if not s:
        raise DomainError("empty entry")
    shown = s[:80]
    suffix = s.startswith(".")
    host = (s[1:] if suffix else s).rstrip(".")
    if not host:
        raise DomainError(f"{shown!r}: no host name")
    if "*" in host:
        raise DomainError(
            f"{shown!r}: no wildcards; write '.example.com' for the domain and all its subdomains"
        )
    if re.search(r"[\s/\\:@?#%\[\]]", host):
        raise DomainError(f"{shown!r}: host name only (no scheme, port, path or credentials)")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise DomainError(f"{shown!r}: not a valid host name") from None
    if len(ascii_host) > 253:
        raise DomainError(f"{shown!r}: too long")
    labels = ascii_host.split(".")
    if not all(_LABEL_RE.match(lb) for lb in labels):
        raise DomainError(f"{shown!r}: not a valid host name")
    if labels[-1].isdigit():
        raise DomainError(f"{shown!r}: IP addresses are not allowed")
    if suffix:
        if len(labels) < 2:
            raise DomainError(f"{shown!r}: a registrable domain (at least two labels) is required")
        if strict and ascii_host in TOO_BROAD_SUFFIXES:
            raise DomainError(f"{shown!r}: too broad (a public suffix or shared hosting domain)")
    return f".{ascii_host}" if suffix else ascii_host


def normalize_domains(items: Sequence[str], *, strict: bool = True) -> list[str]:
    if len(items) > MAX_ALLOWED_DOMAINS:
        raise DomainError(f"too many entries (max {MAX_ALLOWED_DOMAINS})")
    return list(dict.fromkeys(normalize_domain(i, strict=strict) for i in items))


@dataclass(frozen=True)
class LinkPolicyView:
    allowed_domains: list[str]
    default_domains: list[str]
    source: str  # "config" | "runtime"
    updated_at: str | None = None
    updated_by: str | None = None


def _config_domains() -> list[str]:
    out: list[str] = []
    for d in get_settings().copilot.link_allowed_domains:
        try:
            out.append(normalize_domain(d, strict=False))
        except DomainError:
            continue  # a bad config entry must not widen anything: it is simply not allowed
    return list(dict.fromkeys(out))


async def effective_allowed_domains() -> LinkPolicyView:
    default = _config_domains()
    stored = await get_setting(SETTINGS_KEY)
    raw = stored.get("allowed_domains")
    if isinstance(raw, list):
        try:
            return LinkPolicyView(
                normalize_domains([str(x) for x in raw], strict=False),
                default,
                "runtime",
                str(stored.get("updated_at") or "") or None,
                str(stored.get("updated_by") or "") or None,
            )
        except DomainError:
            pass  # corrupt override: fall back to the config (never to "everything")
    return LinkPolicyView(default, default, "config")


async def set_allowed_domains(domains: list[str], *, actor: str) -> LinkPolicyView:
    await set_setting(
        SETTINGS_KEY, {"allowed_domains": domains, "updated_at": utcnow().isoformat(), "updated_by": actor}
    )
    return await effective_allowed_domains()


async def reset_allowed_domains() -> LinkPolicyView:
    """Back to ``copilot.link_allowed_domains`` (the override is blanked; ``settings_kv`` has no delete)."""
    await set_setting(SETTINGS_KEY, {})
    return await effective_allowed_domains()
