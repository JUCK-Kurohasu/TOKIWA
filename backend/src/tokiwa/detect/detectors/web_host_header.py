"""web.host_header_poisoning - a Host / forwarded-host value that is not a plain host name (audit #50 e).

Password-reset poisoning, cache poisoning and routing tricks work when the application builds URLs from the ``Host``
header or from a header meant for proxies (``X-Forwarded-Host``, ``X-Host``, ``Forwarded: host=``): the attacker asks for
a reset mail for the victim with ``X-Forwarded-Host: evil.example`` and the mail carries a link to that host.

Signals (all medium; none of them says whether the application is vulnerable):

* ``host_header.malformed`` - the ``Host`` or an override header holds something that is not ``name[:port]``: ``@``,
  ``/``, ``\\``, ``?``, ``#``, spaces, quotes, ``<``, ``%``, a scheme (``http://evil``), a non-numeric port. (The Gate
  masks e-mail-shaped text as ``[REDACTED:email]``; a ``Host`` that was masked that way contained an ``@`` and counts
  as malformed.) Confidence 0.6.
* ``host_header.forwarded_mismatch`` - an override header names a different host than ``Host``:
  - **client-supplied**: Gate event (dataset ``gate.*``) without the ``gate.peer_ip`` label. The label exists only when
    a configured trusted proxy forwarded the request, so without it the header came from the client, and browsers do
    not send ``X-Forwarded-Host``. If a proxy in front of the Gate is *not* listed in ``gate.trusted_proxies``, every
    request it forwards looks like this: configure the proxy as trusted (or list your host names in
    ``detection.web.host_allowed``);
  - **not allowed**: ``detection.web.host_allowed`` is set and the override value is not in it (any dataset).
  Without an allow-list, non-Gate datasets (access logs behind a reverse proxy, where the proxy sets
  ``X-Forwarded-Host`` itself) are never flagged for a mismatch. Confidence 0.5. On a password-reset / invitation style
  path (the shape of the real attack) the alert gets the tag ``reset_path`` and ``details.reset_like_path``; severity
  stays medium either way.
* ``host_header.unknown_host`` - ``host_allowed`` is set and ``Host`` itself is not in it (virtual-host probing,
  poisoning of the Host header). Confidence 0.5. Off while ``host_allowed`` is empty.

Host names in ``host_allowed``: exact (``app.example.com``) or a parent domain (``example.com`` covers
``login.example.com``), ports ignored. Not covered: duplicate Host headers (``web.header_anomaly``), HTTP/2
``:authority`` vs ``Host`` disagreements (the sensor does not record ``:authority``; TODO(verify)), request-line
absolute URLs, and the application's own use of the value.
"""

from __future__ import annotations

from functools import lru_cache

from tokiwa.detect.base import register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_api_common import note_signal
from tokiwa.detect.web_common import (
    HEADER,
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

_M = Severity.MEDIUM
# Headers that applications read as "the host the client asked for".
_OVERRIDES = ("x-forwarded-host", "x-host", "x-original-host", "x-http-host-override", "x-forwarded-server")
_PLAIN = rx(
    r"^(?:\[[0-9a-f:.]{2,45}\]|[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9_])?\.?)(?::[0-9]{1,5})?$", "host.plain"
)
_FWD_HOST = rx(r"(?:^|[;, ])host=(\"[^\"]{0,300}\"|[^;, ]{0,300})", "host.forwarded_param")
_RESET_PATH = rx(
    r"(?:^|/)(?:forgot|forgotten|reset|recover|password[-_]?reset|lost[-_]?password|invite|invitation|verify|"
    r"confirm|activate|register|signup|sign-up)",
    "host.reset_path",
)

_S_MALFORMED = sig(
    "host_header.malformed",
    r"[@/\\?#<>\"' %]|^[a-z][a-z0-9+.-]{0,15}:/",
    _M,
    confidence=0.6,
    view="raw",
    locations=frozenset({HEADER}),
    description="Host / forwarded-host value is not a plain host name",
)
_S_MISMATCH = sig(
    "host_header.forwarded_mismatch",
    r"^[a-z0-9.-]{1,253}$",
    _M,
    confidence=0.5,
    view="raw",
    locations=frozenset({HEADER}),
    description="forwarded-host header names a different host than Host",
)
_S_UNKNOWN = sig(
    "host_header.unknown_host",
    r"^[a-z0-9.-]{1,253}$",
    _M,
    confidence=0.5,
    view="raw",
    locations=frozenset({HEADER}),
    description="Host is not one of the configured host names",
)


def bare(value: str) -> str:
    """``Example.COM.:8080`` -> ``example.com`` (port, brackets and trailing dot removed, lower-case)."""
    v = value.strip().lower()
    if v.startswith("["):
        return v[1:].split("]", 1)[0]
    return v.split(":", 1)[0].rstrip(".")


@lru_cache(maxsize=8)
def _allowed(raw: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(h.strip().lower().lstrip(".").rstrip(".") for h in raw if h.strip())


def _is_allowed(host: str, allowed: tuple[str, ...]) -> bool:
    return any(host == a or host.endswith("." + a) for a in allowed)


def _override_values(headers: dict[str, str]) -> list[tuple[str, str]]:
    """(header name, one host token) for every override header; comma lists are split (proxy chains)."""
    out: list[tuple[str, str]] = []
    for name in _OVERRIDES:
        value = headers.get(name)
        if value:
            out.extend((name, tok.strip()) for tok in value[:1024].split(",")[:8] if tok.strip())
    fwd = headers.get("forwarded")
    if fwd:
        for m in _FWD_HOST.finditer(fwd[:1024]):
            out.append(("forwarded", m.group(1).strip('"')))
            if len(out) >= 24:
                break
    return out


def _malformed(value: str) -> bool:
    v = value.strip()
    return bool(v) and (_PLAIN.match(v.lower()) is None or "[redacted" in v.lower())


@register_detector
class HostHeaderPoisoningDetector(WebSignatureDetector):
    id = "web.host_header_poisoning"
    name = "Host header poisoning"
    description = (
        "The Host or a forwarded-host header holds something that is not a plain host name, or a forwarded-host header "
        "names another host than Host (password-reset poisoning, cache poisoning, routing tricks)."
    )
    family = "host_header"
    mitre = ("T1190", "T1557")
    default_severity = _M
    locations = frozenset({HEADER})

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        view = get_view(event, ctx)
        if view is None:
            return []
        cfg = web_settings(ctx.settings)
        allowed = _allowed(tuple(cfg.host_allowed))
        host_raw = view.headers.get("host") or view.host
        host = bare(host_raw)
        hits: list[Hit] = []
        if host_raw and _malformed(host_raw):
            hits.append(Hit(_S_MALFORMED, HEADER, "host", clean_label(host_raw, 100)))
        elif allowed and host and not _is_allowed(host, allowed):
            hits.append(Hit(_S_UNKNOWN, HEADER, "host", clean_label(host, 100)))
        gate_client = event.dataset.startswith("gate.") and "gate.peer_ip" not in event.labels
        for name, value in _override_values(view.headers):
            if _malformed(value):
                hits.append(Hit(_S_MALFORMED, HEADER, name, clean_label(value, 100)))
                continue
            other = bare(value)
            if not other or other == host:
                continue
            differs = not _is_allowed(other, allowed) if allowed else gate_client
            if differs:
                hits.append(
                    Hit(_S_MISMATCH, HEADER, name, f"{name}: {clean_label(other, 100)} (Host: {host[:100]})")
                )
        if not hits:
            return []
        hits = hits[:8]
        reset_like = _RESET_PATH.search(view.path_clean[:512]) is not None
        top = hits[0]
        note_signal(ctx, event, cfg.api_signal_window_seconds)
        return self.build_alert(
            event,
            view,
            hits,
            title=f"{self.name}: {top.sig.description} [{top.param}]",
            extra_tags=("reset_path",) if reset_like else (),
            extra_details={
                "reset_like_path": reset_like,
                "client_supplied": gate_client,
                "host_allowed_configured": bool(allowed),
            },
        )
