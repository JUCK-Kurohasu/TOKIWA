"""web.crlf_injection - CR / LF followed by a response header name, aimed at HTTP response splitting (audit #50 e).

``/redirect?url=/%0d%0aSet-Cookie:%20sess=evil`` works when the application copies a request value into a response
header (``Location``, ``Set-Cookie``, a custom header) without removing line breaks: the attacker then writes headers of
their own (session fixation, cache poisoning, XSS through a second response).

The signature is *a line break followed by a header name and a colon* (or a ``HTTP/1.x 200`` status line), after the
shared decoding has turned ``%0d%0a`` / ``%0a`` / ``\\r\\n`` / the Unicode look-alikes U+560A U+560D (they truncate to
LF CR in some stacks) / U+2028 / U+2029 / NEL into the real characters. A bare line break is not enough: every
multi-line form field has one.

Two tiers, because free text in a form body also looks like "headers":

* strong names (``Set-Cookie``, ``Set-Cookie2``, ``Content-Type``, ``Content-Length``, ``Transfer-Encoding``,
  ``Content-Security-Policy`` and ``HTTP/1.x <status>``) - high (0.8) in every location the injection signatures read
  (path, query, cookie, headers, file names, form / JSON values);
* weak names (``Location``, ``Refresh``, ``Link``, ``Content-Disposition``, ``Access-Control-*``, ``X-*``, ``Vary``,
  ``Cache-Control`` ...) - medium (0.6), and **not in request bodies**: "Location: Tokyo" on a line of its own is
  ordinary text in a message field.

Bodies that are multipart (uploaded files may contain anything) and unstructured whole bodies are not read. A CRLF
without a header name after it (log forging, ``%0d%0a`` alone) is not reported.
"""

from __future__ import annotations

from tokiwa.detect.base import register_detector
from tokiwa.detect.web_common import (
    BODY,
    COOKIE,
    FILENAME,
    HEADER,
    HEADER_CUSTOM,
    PATH,
    QUERY,
    Hit,
    HttpView,
    WebSignatureDetector,
    sig,
)
from tokiwa.schemas.common import Severity

_BREAK = r"[\r\n嘊嘍  \x85]"
_STRONG = (
    r"(?:(?:set-cookie2?|content-(?:type|length|security-policy)|transfer-encoding)[ \t]{0,3}:"
    r"|http/[0-9]\.[0-9][ \t]{1,3}[1-5][0-9]{2}\b)"
)
_WEAK_NAMES = (
    r"location|refresh|link|content-(?:disposition|location|encoding|language)|access-control-[a-z-]{1,40}"
    r"|x-[a-z0-9-]{1,40}|vary|cache-control|etag|www-authenticate|strict-transport-security|server|host|connection"
)
_ALL = frozenset({PATH, QUERY, BODY, COOKIE, HEADER, HEADER_CUSTOM, FILENAME})
_NO_BODY = _ALL - {BODY}


@register_detector
class CrlfInjectionDetector(WebSignatureDetector):
    id = "web.crlf_injection"
    name = "CRLF / response header injection"
    description = (
        "A request value contains a line break followed by a response header name (Set-Cookie:, Location:, "
        "Content-Length: ...) or a status line: HTTP response splitting / header injection through a value the "
        "application copies into a response header."
    )
    family = "crlf"
    mitre = ("T1190",)
    default_severity = Severity.HIGH
    locations = _ALL
    signatures = (
        sig(
            "crlf.strong_header",
            _BREAK + r"[ \t]{0,3}" + _STRONG,
            Severity.HIGH,
            confidence=0.8,
            view="lower",
            locations=_ALL,
            description="line break followed by Set-Cookie / Content-* / status line",
        ),
        sig(
            "crlf.header",
            _BREAK + r"[ \t]{0,3}(?:" + _WEAK_NAMES + r")[ \t]{0,3}:",
            Severity.MEDIUM,
            confidence=0.6,
            view="lower",
            locations=_NO_BODY,
            description="line break followed by a response header name",
        ),
    )

    def scan(self, view: HttpView) -> list[Hit]:
        hits = super().scan(view)
        if not hits:
            return hits
        multipart = view.content_type.startswith("multipart/")
        # Whole-body targets (no parameter) and multipart parts are free text / files, not parameter values.
        return [h for h in hits if h.location != BODY or (h.param is not None and not multipart)]
