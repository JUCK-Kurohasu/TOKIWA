"""web.mass_assignment - privileged field names in a write request (audit #50 b, OWASP API3 property-level authorization).

``PATCH /api/users/me {"name":"x","role":"admin","isAdmin":true}`` works when the server binds the whole body onto the
user record. The request is valid JSON with ordinary strings, so nothing else flags it, and the *same* request is what
an admin console or a signup form with a hidden ``role`` field sends all day. A field name alone therefore cannot be
an attack indicator, and this detector is built to stay quiet unless something else points the same way:

* by default **low** (``mass_assignment_severity``; set ``medium`` when your API never takes these fields from clients,
  or remove names from ``mass_assignment_fields`` that your API uses legitimately);
* raised to **medium** (confidence 0.55) when the same request also carries a NoSQL operator or a prototype-pollution
  key, or when the same actor (campaign / session / address, :func:`tokiwa.detect.web_api_common.actor_key`) produced
  another attack-shaped API request within ``api_signal_window_seconds`` (event time). The "other sign" memory only
  holds what the stateless API detectors recorded *before* this event, so the alert rises from the request after the
  other sign, not retroactively.

Only POST / PUT / PATCH requests are looked at, and only field *names* (JSON keys at any depth, form / query parameter
names). Values are not inspected or stored, so the alert cannot say whether the value was an escalation. Names are
compared case-insensitively and ignoring ``_`` and ``-`` (``is_admin`` = ``isAdmin`` = ``is-admin``).
"""

from __future__ import annotations

from functools import lru_cache

from tokiwa.detect.base import register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_api_common import RequestKeys, recent_signals, request_keys
from tokiwa.detect.web_common import (
    BODY,
    JSON_KEYS_PARAM,
    QUERY,
    Hit,
    WebSignatureDetector,
    get_view,
    sig,
    web_settings,
)
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

_LOC = frozenset({QUERY, BODY})
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})

_S_FIELD = sig(
    "mass_assignment.privileged_field",
    r"(?:role|isadmin|is_admin|permissions|privileges)",
    Severity.LOW,
    confidence=0.3,
    view="lower",
    locations=_LOC,
    description="privileged field name in a write request (role, isAdmin, permissions ...)",
)
_S_RAISED = sig(
    "mass_assignment.privileged_field_with_other_sign",
    r"(?:role|isadmin|is_admin|permissions|privileges)",
    Severity.MEDIUM,
    confidence=0.55,
    view="lower",
    locations=_LOC,
    description="privileged field name next to another API attack sign",
)


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "").replace("-", "")


@lru_cache(maxsize=8)
def _fields(raw: tuple[str, ...]) -> frozenset[str]:
    return frozenset(_norm(f) for f in raw if f.strip())


@lru_cache(maxsize=8)
def _ops(raw: tuple[str, ...]) -> frozenset[str]:
    return frozenset(o.strip().lower() for o in raw if o.strip().startswith("$"))


def _same_request_sign(rk: RequestKeys, ops: frozenset[str]) -> str | None:
    tokens = rk.tokens
    if "__proto__" in tokens:
        return "proto_pollution"
    if any(t in ops for t in tokens):
        return "nosql_operator"
    return None


@register_detector
class MassAssignmentDetector(WebSignatureDetector):
    id = "web.mass_assignment"
    name = "Privileged field in a write request"
    description = (
        "A POST / PUT / PATCH request carries a field such as role, isAdmin or permissions. Many APIs bind the whole "
        "body onto a record, so a client that adds such a field can escalate its own privileges (mass assignment). "
        "Admin consoles send the same field legitimately: low alone, medium next to another API attack sign."
    )
    family = "mass_assignment"
    mitre = ("T1190", "T1068")
    default_severity = Severity.LOW
    locations = _LOC

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        view = get_view(event, ctx)
        if view is None or view.method not in _WRITE_METHODS:
            return []
        rk = request_keys(view, ctx)
        if not rk.json_keys and not rk.params:
            return []
        cfg = web_settings(ctx.settings)
        fields = _fields(tuple(cfg.mass_assignment_fields))
        names: dict[tuple[str, str | None], set[str]] = {}
        for k in rk.json_keys:
            if len(k) <= 40 and _norm(k) in fields:
                names.setdefault((BODY, JSON_KEYS_PARAM), set()).add(k)
        for location, label, segs in rk.params:
            for seg in segs:
                if len(seg) <= 40 and _norm(seg) in fields:
                    names.setdefault((location, label), set()).add(seg)
        if not names:
            return []
        raised_by = _same_request_sign(rk, _ops(tuple(cfg.nosql_operators)))
        if raised_by is None and recent_signals(ctx, event, cfg.api_signal_window_seconds):
            raised_by = "recent_api_attack_sign"
        s = _S_RAISED if raised_by else _S_FIELD
        hits = [Hit(s, loc, param, ",".join(sorted(found))[:100]) for (loc, param), found in names.items()]
        severity = Severity(cfg.mass_assignment_severity)
        if raised_by:
            severity = Severity.max(severity, Severity.MEDIUM)
        all_fields = sorted({f for found in names.values() for f in found})[:10]
        return self.build_alert(
            event,
            view,
            hits,
            severity=severity,
            title=f"{self.name}: {', '.join(all_fields)} in {view.method}",
            extra_details={"fields": all_fields, "raised_by": raised_by},
        )
