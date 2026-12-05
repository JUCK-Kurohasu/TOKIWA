"""web.proto_pollution - JavaScript prototype pollution keys in JSON and parameter names (audit #50 b).

``{"__proto__":{"isAdmin":true}}``, ``?__proto__[polluted]=1``, ``?constructor[prototype][isAdmin]=1`` are written to
make a merge / ``qs`` / lodash ``set`` call add a property to ``Object.prototype`` (CVE-2019-10744 lodash,
CVE-2022-24999 qs, ...; RSC Flight abuse is a different, already covered form: ``web.rsc_action_abuse``).

What counts (names only, never values; the view keeps keys, see :mod:`tokiwa.detect.web_api_common`):

* ``__proto__`` as a JSON key or as a segment of a query / form parameter name - high, 0.8. No client has a reason to
  send it.
* ``constructor`` immediately followed by ``prototype`` in a parameter name (``constructor[prototype]``,
  ``constructor.prototype``) - high, 0.8.
* ``constructor`` and ``prototype`` both present as keys of one JSON body - medium, 0.5. The view keeps a flat key
  list, so adjacency is not known; a document that merely mentions both keys (an API description, a class model) is
  possible, hence medium.

Not covered: the words as *values* (``{"path":"__proto__.isAdmin"}`` for lodash ``set``), in the URL path, or in
cookies. TODO(verify): whether any common client library legitimately posts a ``constructor`` + ``prototype`` pair.
"""

from __future__ import annotations

from itertools import pairwise

from tokiwa.detect.base import register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_api_common import note_signal, request_keys
from tokiwa.detect.web_common import (
    BODY,
    JSON_KEYS_PARAM,
    QUERY,
    Hit,
    Signature,
    WebSignatureDetector,
    get_view,
    sig,
    web_settings,
)
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

_H, _M = Severity.HIGH, Severity.MEDIUM
_LOC = frozenset({QUERY, BODY})

_S_PROTO = sig(
    "proto.dunder_proto",
    r"__proto__",
    _H,
    confidence=0.8,
    view="lower",
    locations=_LOC,
    description="__proto__ key (prototype pollution)",
)
_S_CTOR = sig(
    "proto.constructor_prototype",
    r"constructor(?:\]|\.|\[)\[?prototype",
    _H,
    confidence=0.8,
    view="lower",
    locations=_LOC,
    description="constructor.prototype in a parameter name (prototype pollution)",
)
_S_CTOR_FLAT = sig(
    "proto.constructor_prototype_keys",
    r"constructor.{0,200}prototype",
    _M,
    confidence=0.5,
    view="lower",
    locations=_LOC,
    description="constructor and prototype keys in one JSON body (prototype pollution?)",
)


@register_detector
class ProtoPollutionDetector(WebSignatureDetector):
    id = "web.proto_pollution"
    name = "Prototype pollution"
    description = (
        "A JSON key or parameter name is __proto__ or constructor.prototype: the keys that make a JavaScript object "
        "merge add properties to every object (privilege flags, template options, gadget triggers)."
    )
    family = "proto_pollution"
    mitre = ("T1190",)
    default_severity = _H
    locations = _LOC

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        view = get_view(event, ctx)
        if view is None:
            return []
        rk = request_keys(view, ctx)
        if not rk.json_keys and not rk.params:
            return []
        found: dict[tuple[str, str | None, str], Signature] = {}
        if "__proto__" in rk.json_keys:
            found[(BODY, JSON_KEYS_PARAM, "__proto__")] = _S_PROTO
        elif "constructor" in rk.json_keys and "prototype" in rk.json_keys:
            found[(BODY, JSON_KEYS_PARAM, "constructor+prototype")] = _S_CTOR_FLAT
        for location, label, segs in rk.params:
            if "__proto__" in segs:
                found[(location, label, label)] = _S_PROTO
            elif any(a == "constructor" and b == "prototype" for a, b in pairwise(segs)):
                found[(location, label, label)] = _S_CTOR
        if not found:
            return []
        hits = [Hit(s, loc, param, frag[:100]) for (loc, param, frag), s in found.items()]
        note_signal(ctx, event, web_settings(ctx.settings).api_signal_window_seconds)
        return self.build_alert(event, view, hits)
