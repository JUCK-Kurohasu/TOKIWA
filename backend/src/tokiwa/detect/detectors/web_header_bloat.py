"""``web.header_bloat``: header names or values far longer than a client sends (audit #58, observation mode).

Why: header *names* are chosen by the sender and are the cheapest way to fill space. The Gate records every distinct
name (up to 64) without clipping them, and the evidence list a triage prompt is built from used to lose the real
payloads behind them (#58: 30 names x 500 characters per request). The triage side is fixed by the per-event budget
(``tokiwa.triage.fit``); this detector says that somebody is doing it, so the alert exists for the analyst even when
the LLM is off.

Signals (any one is enough; all measured on what the event recorded):

* ``header_bloat.name``  - a header name longer than :data:`NAME_CHARS` (real names are < 40: the longest registered
  ones, ``access-control-request-headers`` ... are about 30).
* ``header_bloat.names`` - all recorded names together longer than :data:`NAMES_TOTAL_CHARS`.
* ``header_bloat.value`` - one header value longer than :data:`VALUE_CHARS`. Headers that legitimately carry a lot
  are exempt (:data:`LONG_VALUE_HEADERS`: Cookie, Authorization / JWT, Referer ...). The Gate clips a value at
  ``gate.capture_field_chars`` (8192) + tail, so the value threshold has to stay below that to ever fire. A value the
  Gate left out of the event (``...[truncated N chars]`` and nothing else) counts with its N.

Observation mode (:data:`OBSERVE_ONLY`, default ``True``, same approach as ``net.prefix_rotation``): the thresholds
are reasoned, not measured on real traffic. Every alert is INFO (never opens an incident, never reaches triage
proposals) and ``details.severity_if_enforced`` says what it would have been (LOW). A large Cookie, a JWT or a long
``Accept`` list never trigger it.

Where to adjust: the constants below (a module edit; a ``detection.web`` setting is the natural follow-up once the
numbers are measured), or ``detection.disabled_detectors: [web.header_bloat]`` to turn it off.
"""

from __future__ import annotations

import re
from typing import Any

from tokiwa.detect.base import Detector, register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_common import clean_label, get_view
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event, EventKind

OBSERVE_ONLY = True  # False: LOW alerts instead of INFO
NAME_CHARS = 64
NAMES_TOTAL_CHARS = 2048
VALUE_CHARS = 4096
# Legitimately long: cookies (browsers send up to ~8 KB), credentials (JWT / bearer tokens), URLs of the referring
# page, client-certificate and signature carriers.
LONG_VALUE_HEADERS = frozenset(
    {
        "cookie",
        "authorization",
        "proxy-authorization",
        "referer",
        "origin",
        "x-amzn-trace-id",
        "x-forwarded-client-cert",
        "ssl-client-cert",
        "signature",
        "signature-input",
    }
)
MAX_SAMPLE = 5
_LEFT_OUT = re.compile(r"\.\.\.\[truncated (\d{1,12}) chars\]")


def _value_chars(value: str) -> int:
    left_out = _LEFT_OUT.fullmatch(value)
    return int(left_out.group(1)) if left_out else len(value)


@register_detector
class HeaderBloatDetector(Detector):
    id = "web.header_bloat"
    name = "Abnormally long header names or values"
    description = (
        "A request header name over 64 characters, header names that together fill over 2 KB, or a header value "
        "over 4 KB in a header that does not normally carry that much (Cookie, Authorization and Referer are "
        "exempt). Padding of this kind pushes the payload out of what sensors and analysts (and LLM prompts) keep "
        "of a request. Observation mode by default: INFO only, details.severity_if_enforced says what it would "
        "be. Compare the recorded names with the request the application logged."
    )
    category = AlertCategory.ANOMALY
    kinds = frozenset({EventKind.HTTP})
    mitre = ("T1190",)
    default_severity = Severity.LOW

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        http = event.http
        if http is None:
            return []
        names = list(http.header_order) or list(http.headers)
        found: list[tuple[str, str]] = []
        long_names = [n for n in names if len(n) > NAME_CHARS]
        if long_names:
            found.append(
                ("header_bloat.name", f"{len(long_names)} header name(s) over {NAME_CHARS} characters")
            )
        total = sum(len(n) for n in names)
        if total > NAMES_TOTAL_CHARS:
            found.append(("header_bloat.names", f"header names total {total} characters"))
        long_values = [
            k
            for k, v in http.headers.items()
            if k.lower() not in LONG_VALUE_HEADERS and _value_chars(v) > VALUE_CHARS
        ]
        if long_values:
            found.append(
                ("header_bloat.value", f"{len(long_values)} header value(s) over {VALUE_CHARS} chars")
            )
        if not found:
            return []
        view = get_view(event, ctx)
        if view is None:
            return []
        top_id, label = found[0]
        severity = Severity.INFO if OBSERVE_ONLY else Severity.LOW
        details: dict[str, Any] = {
            "matched": label,
            "signature": top_id,
            "signatures": [f[0] for f in found],
            "location": "header",
            "param": None,
            "indicators": [{"signature": f[0], "detail": f[1]} for f in found],
            "method": view.method,
            "status": view.status,
            "header_count": len(names),
            "longest_name": max((len(n) for n in names), default=0),
            "names_total_chars": total,
            "thresholds": {"name": NAME_CHARS, "names_total": NAMES_TOTAL_CHARS, "value": VALUE_CHARS},
            # attacker-chosen: short printable samples only
            "long_name_sample": [clean_label(n, 40) for n in long_names[:MAX_SAMPLE]],
            "long_value_headers": [clean_label(k, 40) for k in long_values[:MAX_SAMPLE]],
        }
        tags = ["web", "header_bloat", *(f[0] for f in found)]
        if OBSERVE_ONLY:
            details["severity_if_enforced"] = Severity.LOW.value
            tags.append("observe_only")
        return [
            self.draft(
                event,
                title=f"{self.name}: {label}"[:200],
                description=self.description,
                severity=severity,
                confidence=0.5,
                entities=view.entities(None),
                tags=list(dict.fromkeys(tags)),
                fingerprint=f"{self.id}|{event.source_ip or '-'}|{top_id}",
                details=details,
            )
        ]
