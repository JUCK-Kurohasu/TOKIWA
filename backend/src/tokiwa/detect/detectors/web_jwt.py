"""web.jwt_header - a JWT with a hostile header that the server can still read (audit #50 c).

``Authorization: Bearer eyJhbGciOiJub25lIn0.<payload>.`` (``alg: none``), ``"kid":"../../../dev/null"``,
``"jku":"https://evil.example/jwks.json"`` and an embedded ``jwk`` are the standard ways to make a JWT library accept a
forged token. The ``Authorization`` header and most places a token travels (Cookie, ``token=`` parameters) are masked
by the sensors before the server sees them, so almost all of this is detected on the *Gate* side, from the token's
**header segment only**, and reaches the server as a class label: see :mod:`tokiwa.payload_shapes` (``jwt_*`` classes),
the ``gate.hidden_signals`` label and ``web.masked_payload`` (ADR-0007 C). Nothing of the payload or the signature is
read, returned or stored there or here.

This detector covers the remaining path: a token that is **not** masked, so the header is readable in the event. That
happens when a sensor other than the Gate ships ``Authorization`` unmasked (a custom ingest client), and for a token in
a place no masking rule covers: an ``alg: none`` token has an empty signature, which the ``jwt`` redaction pattern
(which wants three segments) does not match, so ``?x=<token>`` or ``{"x":"<token>"}`` stays visible. It reads the
``Authorization`` / ``Proxy-Authorization`` header values and every inspected value (query, form / JSON values, cookies,
other headers).

Classes (``tokiwa.payload_shapes.JWT_SHAPES``) and severity here, where the event itself is the evidence (no label a sender
could forge): ``jwt_alg_none`` high (0.8), ``jwt_kid_path`` high (0.8), ``jwt_kid_injection`` high (0.75),
``jwt_key_url`` medium (0.5; some identity providers do publish ``jku``, so a token that carries it is not by itself an
attack; TODO(verify) which common IdPs set it), ``jwt_embedded_key`` medium (0.5; DPoP proofs, ``typ: dpop+jwt``, carry
a ``jwk`` by design and are excluded). The alert says that the token's header had the shape, never what the token was.
"""

from __future__ import annotations

from tokiwa import payload_shapes
from tokiwa.detect.base import register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_api_common import note_signal
from tokiwa.detect.web_common import (
    ALL_LOCATIONS,
    HEADER,
    Hit,
    WebSignatureDetector,
    get_view,
    sig,
    web_settings,
)
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

_H, _M = Severity.HIGH, Severity.MEDIUM
_AUTH_HEADERS = ("authorization", "proxy-authorization")
_SIGS = {
    "jwt_alg_none": sig(
        "jwt.alg_none",
        r"eyj[a-z0-9_-]{4,}\.",
        _H,
        confidence=0.8,
        view="raw",
        locations=ALL_LOCATIONS,
        description='JWT header "alg":"none" (signature verification bypass)',
    ),
    "jwt_kid_path": sig(
        "jwt.kid_path",
        r"eyj[a-z0-9_-]{4,}\.",
        _H,
        confidence=0.8,
        view="raw",
        locations=ALL_LOCATIONS,
        description="JWT header kid is a file path (../../dev/null, /etc/...)",
    ),
    "jwt_kid_injection": sig(
        "jwt.kid_injection",
        r"eyj[a-z0-9_-]{4,}\.",
        _H,
        confidence=0.75,
        view="raw",
        locations=ALL_LOCATIONS,
        description="JWT header kid carries SQL / shell metacharacters",
    ),
    "jwt_key_url": sig(
        "jwt.key_url",
        r"eyj[a-z0-9_-]{4,}\.",
        _M,
        confidence=0.5,
        view="raw",
        locations=ALL_LOCATIONS,
        description="JWT header names a key URL (jku / x5u)",
    ),
    "jwt_embedded_key": sig(
        "jwt.embedded_key",
        r"eyj[a-z0-9_-]{4,}\.",
        _M,
        confidence=0.5,
        view="raw",
        locations=ALL_LOCATIONS,
        description="JWT header embeds its own verification key (jwk)",
    ),
}


@register_detector
class JwtHeaderDetector(WebSignatureDetector):
    id = "web.jwt_header"
    name = "JWT with a hostile header"
    description = (
        "A JWT that the server can read has a header of the forgery kind: alg none, a kid that is a path or an injection "
        "string, a jku / x5u key URL, or an embedded jwk. (Tokens the sensors mask are reported by web.masked_payload "
        "from the Gate's classification of the header.)"
    )
    family = "jwt"
    mitre = ("T1190", "T1550.001")
    default_severity = _H
    locations = ALL_LOCATIONS

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        view = get_view(event, ctx)
        if view is None:
            return []
        found: dict[str, tuple[str, str | None]] = {}  # class -> (location, parameter / header name)
        for name in _AUTH_HEADERS:
            value = view.headers.get(name)
            if value and ("ey" in value or "ew" in value):
                for cls in payload_shapes.jwt_classes(value):
                    found.setdefault(cls, (HEADER, name))
        for t in view.targets:
            text = t.decoded
            if len(found) >= len(_SIGS) or not text or not ("ey" in text or "ew" in text):
                continue
            for cls in payload_shapes.jwt_classes(text):
                found.setdefault(cls, (t.location, t.param))
        if not found:
            return []
        hits = [Hit(_SIGS[cls], loc, param, cls) for cls, (loc, param) in sorted(found.items())]
        note_signal(ctx, event, web_settings(ctx.settings).api_signal_window_seconds)
        return self.build_alert(event, view, hits, extra_details={"classes": sorted(found)})
