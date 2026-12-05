"""web.open_redirect - an external URL (or a filter-bypass spelling of one) in a redirect-target parameter (audit #50 e).

``/login?next=//evil.example/``, ``?returnUrl=https://evil.example/``, ``?continue=/\\evil.example`` send a user who
just authenticated to an attacker's page. Only *parameters with redirect-like names* are looked at
(``detection.web.redirect_params``: next, redirect, return_url, continue, goto, dest ...). A bare ``url=`` / ``link=``
is not in the default list (share dialogs and link outs carry external URLs by design, and fetch-style ``url=`` belongs
to ``web.ssrf``); add it when your application uses it as a redirect target.

What is reported, and why the tiers differ:

* medium (0.6) - the **filter-bypass spellings**: a scheme-relative ``//host`` or any spelling a browser normalises to
  it (``/\\host``, ``\\/host``, ``\\\\host``, ``/<TAB>/host``, ``https:///host``) and ``https://trusted.example@evil.example``
  (user-info trick). An application that really wants a same-site path never sends these.
* low (0.4) - a plain absolute URL whose host is not the request's ``Host`` and not in ``redirect_trusted_hosts``. It
  is a weak signal on its own (logout / SSO flows legitimately carry absolute URLs).
* ``redirect_uri`` / ``post_logout_redirect_uri`` (OAuth / OIDC parameter names) with a plain absolute URL are not
  reported at all: they are absolute by specification and pre-registered by the authorisation server. Their bypass
  spellings are still medium.

Decoding: the shared view has already URL / HTML / ``\\u`` decoded the value; tabs, line feeds and NULs are removed here
(WHATWG URL parsing ignores them) and ``\\`` is read as ``/`` (browsers do for http / https).

Not covered: ``https:evil.example`` / ``https:/evil.example`` (the parse depends on the base URL; TODO(verify)), open
redirects through the *path* (``/redirect/https://evil``), ``Referer`` / ``Host`` driven redirects, DOM-based redirects
(the server never sees the fragment). Same-host comparison uses the request ``Host`` only; behind a reverse proxy that
rewrites it, list your public host names in ``redirect_trusted_hosts``.
"""

from __future__ import annotations

import re
from functools import lru_cache

from tokiwa.detect.base import register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_api_common import note_signal
from tokiwa.detect.web_common import (
    BODY,
    QUERY,
    Hit,
    WebSignatureDetector,
    clean_label,
    get_view,
    rx,
    sig,
    web_settings,
)
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

_LOC = frozenset({QUERY, BODY})
_STRIP = re.compile(r"[\t\n\r\x00]")
_LEADING = re.compile(r"^[\x00-\x20]+")
_ABS = rx(r"^[a-z][a-z0-9+.-]{0,15}:/{2,}", "redirect.absolute")
# Parameter names of OAuth / OIDC redirects (normalised: lower-case, no "_" / "-").
_OAUTH_NAMES = frozenset({"redirecturi", "postlogoutredirecturi"})

_S_BYPASS = sig(
    "open_redirect.bypass_spelling",
    r"^[/\\]{2}[^/\\]",
    Severity.MEDIUM,
    confidence=0.6,
    view="value",
    locations=_LOC,
    description="redirect target written as //host (or an equivalent spelling) or with user-info",
)
_S_EXTERNAL = sig(
    "open_redirect.external_url",
    r"^https?://",
    Severity.LOW,
    confidence=0.4,
    view="value",
    locations=_LOC,
    description="redirect target is an external absolute URL",
)


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "").replace("-", "")


@lru_cache(maxsize=8)
def _names(raw: tuple[str, ...]) -> frozenset[str]:
    return frozenset(_norm(n) for n in raw if n.strip())


@lru_cache(maxsize=8)
def _trusted(raw: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(h.strip().lower().lstrip(".").rstrip(".") for h in raw if h.strip())


def _bare_host(authority: str) -> tuple[str, bool]:
    """(host without port / brackets / trailing dot, had user-info) of a URL authority."""
    userinfo = "@" in authority
    host = authority.rsplit("@", 1)[-1]
    host = host[1:].split("]", 1)[0] if host.startswith("[") else host.split(":", 1)[0]
    return host.strip().lower().rstrip("."), userinfo


def analyse(value: str, request_host: str, trusted: tuple[str, ...]) -> tuple[str, str] | None:
    """(kind, target host) when ``value`` redirects off-site, else None. kind: "bypass" | "absolute"."""
    v = _STRIP.sub("", _LEADING.sub("", value[:2048]))
    if not v:
        return None
    head = v[:64].replace("\\", "/")
    if head.startswith("//"):
        kind = "bypass"
        rest = v.replace("\\", "/", 64).lstrip("/")
    elif _ABS.match(head.lower()):
        after = head[head.index(":") + 1 :]
        # "https:///host" / "https:////host": browsers ignore the extra slashes, filters looking for "://" do not.
        kind = "bypass" if len(after) - len(after.lstrip("/")) > 2 else "absolute"
        rest = v[v.index(":") + 1 :].replace("\\", "/", 64).lstrip("/")
    else:
        return None
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0][:256]
    host, userinfo = _bare_host(authority)
    if not host:
        return None
    if userinfo:
        kind = "bypass"
    if host == request_host or any(host == t or host.endswith("." + t) for t in trusted):
        return None
    return kind, host


@register_detector
class OpenRedirectDetector(WebSignatureDetector):
    id = "web.open_redirect"
    name = "Open redirect attempt"
    description = (
        "A redirect-target parameter (next, returnUrl, continue, redirect_to ...) points off-site, or uses a spelling "
        "that browsers normalise to an off-site URL (//host, /\\host, user@host). Phishing after login, OAuth code theft."
    )
    family = "open_redirect"
    mitre = ("T1190", "T1566.002")
    default_severity = Severity.LOW
    locations = _LOC

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        view = get_view(event, ctx)
        if view is None:
            return []
        cfg = web_settings(ctx.settings)
        names = _names(tuple(cfg.redirect_params))
        trusted = _trusted(tuple(cfg.redirect_trusted_hosts))
        request_host = _bare_host(view.host)[0]
        hits: list[Hit] = []
        for t in view.targets:
            if t.location not in _LOC or not t.param or len(hits) >= 5:
                continue
            name = _norm(t.param.rsplit("[", 1)[-1].rstrip("]").rsplit(".", 1)[-1])
            if name not in names:
                continue
            result = analyse(t.value, request_host, trusted)
            if result is None:
                continue
            kind, host = result
            if kind == "absolute" and name in _OAUTH_NAMES:
                continue
            s = _S_BYPASS if kind == "bypass" else _S_EXTERNAL
            hits.append(
                Hit(s, t.location, t.param, f"{clean_label(t.param, 40)} -> {clean_label(host, 100)}")
            )
        if not hits:
            return []
        top = max(hits, key=lambda h: h.sig.severity.rank)
        if top.sig.severity.rank >= Severity.MEDIUM.rank:
            note_signal(ctx, event, cfg.api_signal_window_seconds)
        return self.build_alert(
            event,
            view,
            hits,
            title=f"{self.name}: {top.fragment}",
            extra_details={"target_hosts": sorted({h.fragment.split(" -> ")[-1] for h in hits})},
        )
