"""Helpers shared by the API-attack detectors (audit #50): request keys, actor key, and a small "other signs" memory.

Why a separate module: ``detect/web_common.py`` is the shared request view and is edited by other lanes (inspection
range). The API-attack detectors only need three more things from the request, and keeping them here keeps those
detectors independent of that file:

* :func:`request_keys` - the *names* a request carries (JSON keys at every depth, query / form parameter names split
  at ``[`` ``]`` ``.``), because NoSQL operators, prototype-pollution keys and privileged fields are key-shaped, not
  value-shaped. The view already folds JSON keys into one ``(json keys)`` target; this reads that target (and falls
  back to a bounded regex when the body was cut and is no longer valid JSON).
* :func:`actor_key` - who a stateful API detector counts: the campaign (ADR-0008 C), else the actor session, else the
  address.
* :func:`note_signal` / :func:`recent_signals` - the stateless API detectors record that an actor produced an
  attack-shaped request, so a weak signal (privileged field names) can be raised when the same actor also produced a
  strong one. In-memory, per detection context, bounded by TTL.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from tokiwa.aidetect.detectkit import actor_session_id
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_common import (
    BODY,
    JSON_KEYS_PARAM,
    OVERFLOW_PARAM,
    OVERFLOW_SEP,
    QUERY,
    HttpView,
    rx,
)
from tokiwa.schemas.events import Event

_SCRATCH = "web.api_keys"
_SPLIT = rx(r"[\[\].]+", "api.key_split")
# Keys of a JSON body that was cut by the Gate's capture limit (so ``json.loads`` failed and the view has no key
# target): ``"role": ...``. Bounded name length, bounded number of matches.
_JSON_KEY = rx(r'"([^"\\\r\n]{1,64})"[ \t\r\n]{0,8}:', "api.json_key")
MAX_KEYS = 2048
MAX_FALLBACK_KEYS = 512


@dataclass(slots=True)
class RequestKeys:
    """Lower-case key names of one request."""

    json_keys: set[str] = field(default_factory=set)
    # (location, parameter label, segments) of every query / form parameter name, e.g. ``pass[$ne]`` ->
    # ("query", "pass[$ne]", ("pass", "$ne")). JSON leaves appear here too (dotted path as the label).
    params: list[tuple[str, str, tuple[str, ...]]] = field(default_factory=list)
    from_cut_body: bool = False

    @property
    def tokens(self) -> set[str]:
        out = set(self.json_keys)
        for _, _, segs in self.params:
            out.update(segs)
        return out


def segments(name: str) -> tuple[str, ...]:
    """``user[password][$ne]`` / ``a.b`` -> its parts, lower-cased."""
    return tuple(s for s in _SPLIT.split(name.lower()) if s)


def request_keys(view: HttpView, ctx: DetectionContext | None = None) -> RequestKeys:
    if ctx is not None:
        cached = ctx.scratch.get(_SCRATCH)
        if isinstance(cached, tuple) and cached[0] is view:
            rk: RequestKeys = cached[1]
            return rk
    rk = RequestKeys()
    whole_body: str | None = None
    for t in view.targets:
        if t.location == BODY and t.param == JSON_KEYS_PARAM:
            rk.json_keys.update(k for k in t.lower.split(OVERFLOW_SEP)[:MAX_KEYS] if k)
        elif t.location in (QUERY, BODY) and t.param and t.param != OVERFLOW_PARAM:
            segs = segments(t.param)
            if segs and len(rk.params) < MAX_KEYS:
                rk.params.append((t.location, t.param, segs))
        elif t.location == BODY and t.param is None and whole_body is None:
            whole_body = t.lower
    if not rk.json_keys and whole_body and whole_body.lstrip()[:1] in ("{", "["):
        # Not valid JSON any more (capture cut): take the key-shaped strings out of the text we do have.
        for n, m in enumerate(_JSON_KEY.finditer(whole_body)):
            if n >= MAX_FALLBACK_KEYS:
                break
            rk.json_keys.add(m.group(1))
        rk.from_cut_body = bool(rk.json_keys)
    if ctx is not None:
        ctx.scratch[_SCRATCH] = (view, rk)
    return rk


def actor_key(event: Event) -> str:
    """The unit a stateful API detector counts: campaign (ADR-0008 C), else actor session, else address.

    This follows the same actor unit as the alert fingerprints of the other web detectors. It inherits their limits:
    clients behind one NAT address with the same client fingerprint share a key, and an actor that changes address
    *and* client fingerprint per request is not grouped. Whatever refines the actor unit (ADR-0008 follow-ups) refines
    this too.
    """
    if event.campaign_id:
        return f"campaign:{event.campaign_id}"
    if session_id := actor_session_id(event):
        return f"session:{session_id}"
    return f"ip:{event.source_ip or '-'}"


# --- "other signs" memory ---------------------------------------------------------------------------------
_NS = "web.api_signal"


def note_signal(ctx: DetectionContext, event: Event, ttl: float) -> None:
    """Record that this actor sent an attack-shaped API request (read by :func:`recent_signals`)."""
    ctx.state.set(_NS, actor_key(event), event.timestamp.timestamp(), ttl=max(ttl, 1.0))


def recent_signals(ctx: DetectionContext, event: Event, window: float) -> bool:
    """True when this actor produced an attack-shaped API request within ``window`` seconds (event time)."""
    last = ctx.state.get(_NS, actor_key(event))
    return last is not None and abs(event.timestamp.timestamp() - float(last)) <= window
