"""web.nosql_injection - MongoDB-style operator injection in JSON keys and bracketed parameter names (audit #50 b).

``{"username":"admin","password":{"$ne":null}}`` and ``?user=admin&pass[$regex]=.*`` turn a credential comparison into
"anything but null" / "matches anything". No injection signature sees it: there is no quote, no SQL, only a *key* that
starts with ``$``. This detector reads key names (:func:`tokiwa.detect.web_api_common.request_keys`), not values.

Severity tiers (why they are not all high): comparison operators are ordinary query syntax for some REST APIs
(Strapi ``filters[x][$eq]=``, Feathers ``$in`` / ``$or``), so the *operator alone* is only ``nosql_generic_severity``
(default low). It is raised when the request shows what the attack is for:

* high   - ``$where`` / ``$function`` / ``$accumulator`` (they carry server-side JavaScript), or an operator applied
           to a credential-like field (``password[$ne]``, ``{"password":{"$ne":null}}``): no client has a reason to
           compare a password with an operator. Confidence 0.8.
* medium - an operator in a request to a login-like path (``detection.web.login_path_regex``). Confidence 0.6.
* low    - any other operator. Confidence 0.4.

For JSON bodies the parent of an operator is not known (the view keeps a flat key list), so "credential field" means
"a credential key and an operator key are both present in the body". Known limits: operators sent as *values*
(``user=admin&pass=$ne``), as dotted paths inside a string, or after the Gate's capture limit are not seen; the
Sigma rule ``be88336f`` also fires on ``$where`` (it is mapped to ``web.sqli`` in ``sigma/overlap.py``; this detector
reports the operator class separately and also covers the form / query spellings).
"""

from __future__ import annotations

from functools import lru_cache

from tokiwa.config import WebDetectionSettings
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
    compile_user_regex,
    get_view,
    sig,
    web_settings,
)
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

_H, _M, _L = Severity.HIGH, Severity.MEDIUM, Severity.LOW
_LOC = frozenset({QUERY, BODY})
_DEFAULT_LOGIN_RE = str(WebDetectionSettings.model_fields["login_path_regex"].default)
# Operators that execute JavaScript on the database server.
_CODE_OPS = frozenset({"$where", "$function", "$accumulator"})

_S_CODE = sig(
    "nosql.code_operator",
    r"\$(?:where|function|accumulator)",
    _H,
    confidence=0.8,
    view="lower",
    locations=_LOC,
    description="NoSQL operator that runs JavaScript ($where / $function / $accumulator)",
)
_S_CRED = sig(
    "nosql.credential_operator",
    r"\$(?:ne|gt|gte|lt|lte|in|nin|regex|exists|not|or|and)\b",
    _H,
    confidence=0.8,
    view="lower",
    locations=_LOC,
    description="NoSQL operator applied to a credential field (authentication bypass shape)",
)
_S_LOGIN = sig(
    "nosql.login_operator",
    r"\$(?:ne|gt|gte|lt|lte|in|nin|regex|exists|not|or|and)\b",
    _M,
    confidence=0.6,
    view="lower",
    locations=_LOC,
    description="NoSQL operator in a request to a login-like path",
)
_S_GENERIC = sig(
    "nosql.operator",
    r"\$(?:ne|gt|gte|lt|lte|in|nin|regex|exists|not|or|and)\b",
    _L,
    confidence=0.4,
    view="lower",
    locations=_LOC,
    description="NoSQL query operator in a key or parameter name",
)


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "").replace("-", "")


@lru_cache(maxsize=8)
def _ops(raw: tuple[str, ...]) -> frozenset[str]:
    return frozenset(o.strip().lower() for o in raw if o.strip().startswith("$"))


@lru_cache(maxsize=8)
def _credentials(raw: tuple[str, ...]) -> frozenset[str]:
    return frozenset(_norm(c) for c in raw if c.strip())


@register_detector
class NosqlInjectionDetector(WebSignatureDetector):
    id = "web.nosql_injection"
    name = "NoSQL operator injection"
    description = (
        "A JSON key or bracketed parameter name is a MongoDB-style operator ($ne, $gt, $regex, $where ...), the shape of "
        "NoSQL authentication bypass and query injection. Operators next to credential fields are high; a bare "
        "operator is low because some REST APIs use them as query syntax."
    )
    family = "nosql"
    mitre = ("T1190", "T1110")
    default_severity = _M
    locations = _LOC

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        view = get_view(event, ctx)
        if view is None:
            return []
        rk = request_keys(view, ctx)
        if not rk.json_keys and not rk.params:
            return []
        cfg = web_settings(ctx.settings)
        ops = _ops(tuple(cfg.nosql_operators))
        creds = _credentials(tuple(cfg.nosql_credential_fields))
        login = compile_user_regex(cfg.login_path_regex, _DEFAULT_LOGIN_RE).search(view.path_clean[:2048])
        found: dict[tuple[str, str | None, str], Signature] = {}

        def classify(op: str, cred_next_to: bool) -> Signature:
            if op in _CODE_OPS:
                return _S_CODE
            if cred_next_to:
                return _S_CRED
            return _S_LOGIN if login else _S_GENERIC

        json_ops = [k for k in rk.json_keys if k in ops]
        if json_ops:
            has_cred = any(_norm(k) in creds for k in rk.json_keys)
            for op in json_ops:
                found[(BODY, JSON_KEYS_PARAM, op)] = classify(op, has_cred)
        for location, label, segs in rk.params:
            for i, seg in enumerate(segs):
                if seg in ops:
                    cred_next_to = i > 0 and _norm(segs[i - 1]) in creds
                    key = (location, label, seg)
                    prev = found.get(key)
                    new = classify(seg, cred_next_to)
                    if prev is None or new.severity.rank > prev.severity.rank:
                        found[key] = new
        if not found:
            return []
        hits = [Hit(s, loc, param, op) for (loc, param, op), s in found.items()]
        top = max(hits, key=lambda h: (h.sig.severity.rank, h.sig.confidence))
        severity: Severity | None = None
        if top.sig is _S_GENERIC:
            severity = Severity(cfg.nosql_generic_severity)
        if (severity or top.sig.severity).rank >= _M.rank:
            note_signal(ctx, event, cfg.api_signal_window_seconds)
        ops_seen = sorted({h.fragment for h in hits})[:10]
        title = f"{self.name}: {top.sig.description}"
        if top.param and top.param != JSON_KEYS_PARAM:
            title += f" [{top.location} '{top.param[:60]}']"
        return self.build_alert(
            event,
            view,
            hits,
            severity=severity,
            title=title,
            extra_details={"operators": ops_seen, "from_cut_body": rk.from_cut_body},
        )
