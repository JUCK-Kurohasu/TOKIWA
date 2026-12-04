"""web.bola - object-ID enumeration against one route (OWASP API1 BOLA / IDOR) (audit #50 a).

``GET /api/orders/1000`` ... ``/api/orders/1059`` with a 403 between the 200s is how an AI pentest agent (or a person
with ``seq``) checks whether the server verifies that an order belongs to the caller. Each request is valid; only the
*set* of IDs one actor walks through a route is the signal. Nothing else in TOKIWA counts it: the credential and
error-burst detectors need 401s / many routes, and a run of 200s or a mix of 200 and 403 triggers none of them.

How it counts
-------------
* **Route template** - the decoded path with every number / UUID / long hex segment replaced by ``{n}`` / ``{id}`` (the
  same segment classes as :func:`tokiwa.detect.web_common.path_key`, but up to 10 segments and *keeping the values*;
  ``path_key`` stops at 3 segments, so ``/api/v1/orders/123`` would lose the ID), plus the method, plus ID-looking query
  parameters (``?id=``, ``?order_id=``). A request with no ID in it is ignored.
* **Actor** - :func:`tokiwa.detect.web_api_common.actor_key`: the campaign (ADR-0008 C) when the enricher assigned one,
  else the actor session, else the source address. **This inherits the actor-unit limits of ADR-0008 and its follow-ups
  (P7):** clients behind one NAT address with the same client fingerprint share a key (so a busy office whose users each
  open their own order can look like one enumerator: the sequentiality condition and the thresholds are what keep
  that quiet), and an actor that changes address *and* fingerprint per request is not seen as one. When the actor unit
  improves, this detector improves with it; it has no identity of its own (the application's user is not visible: the
  ``Authorization`` header and cookies are masked by the sensors).
* **Window** - the distinct ID values seen for (actor, route) in the last ``bola_window_seconds`` of *event time* (default
  300), with the last status of each. State is in memory, per detection context, bounded: at most ``bola_max_tracked``
  (actor, route) pairs (least recently used leave first) and 256 IDs per pair.

When it fires (``details`` has every number)
--------------------------------------------
* ``bola.enumeration_mixed`` - at least ``bola_min_ids_mixed`` (12) distinct IDs, of which at least 3 got a status in
  ``bola_denied_statuses`` (403, 404) and at least 2 succeeded (2xx): the server answers differently for IDs the caller
  does or does not own. medium, 0.65.
* ``bola.enumeration_sequential`` - at least ``bola_min_ids`` (30) distinct numeric IDs, at least 70% of them within 5 of
  the next-smaller one (a counter being walked); for non-numeric IDs (UUIDs) twice that count. medium, 0.55.
* high (0.8) - sequential, at least ``bola_min_ids`` IDs *and* at least 5 denied, by a caller that sent a credential:
  a counter walked at scale with the server visibly refusing part of it.

Who is asking (audit L16 benign corpus)
---------------------------------------
BOLA is an *authorization* flaw: someone logged in as one user reads another user's object. Without a credential there
is no principal whose authority could be exceeded, and an anonymous client walking IDs is a crawler or a scraper far more
often than an exploit (the benign corpus has a search-engine crawler walking ``/products/1..59`` with 404s past the last
product, which used to come out high, open an incident and propose a rate limit). So the request's credential decides
the ceiling - ``details["credentials"]``:

* ``present`` - an ``Authorization`` / ``Proxy-Authorization`` / ``Cookie`` / ``X-Api-Key`` / ``X-Auth-Token`` header
  with a value on any request of the window (the sensors keep the name and mask the value, which is all this needs):
  the levels above apply.
* ``absent`` - Gate events (``gate.*``: the Gate records those five headers wherever they are in the request, padding
  cannot push them out - ``gate.capture.PRIORITY_HEADERS``) without any of them: the severity of
  ``detection.web.bola_unauthenticated_severity`` (``info`` / ``low`` / ``medium``; default ``low``; confidence 0.4,
  0.55 for ``medium``) with ``bola.unauthenticated``, never high, so never a proposal. Decision 5C (PR #243 review):
  the setting exists because the right answer depends on the site. BOLA proper needs a principal, but URL-only access
  to somebody else's data exists too (unauthenticated IDOR: sequential invoice or order-confirmation URLs, a
  ``/users/1234/export`` that answers without a login), and for an API like that an anonymous walk is the attack, not
  noise. An organisation whose enumerable routes are public catalogues sets ``info`` (no incident; the alert is still
  stored); one with APIs that return personal data without a login sets ``medium``. Nothing in the request tells the
  two apart (TODO(verify): whether a route needs a login is not visible to the detector), so it is a per-deployment
  choice; ``bola_exclude_path_regex`` handles a single public route.
* ``unknown`` - a source that does not record request headers (nginx / Zeek access logs): at most medium, because
  nothing shows an authenticated principal; the first two signatures are unchanged.

An analytics-only cookie counts as a credential (the value is masked, so it cannot be told apart): a crawler that keeps
a cookie jar is treated as logged in.

An alert is raised again for the same (actor, route) only when its level rises, or one window after the last alert.

Known limits and false positives: public catalogue or archive crawlers (``/product/1`` .. ``/product/500``) look like
sequential enumeration by design (``bola_unauthenticated_severity`` without credentials, medium behind a login; add the route to
``bola_exclude_path_regex``); pagination such as
``/page/1..40`` is a counter too; a deleted-item list that 404s next to 200s can look mixed. Slow enumeration spread over
more than the window, and enumeration with random order, are not seen. TODO(verify): the thresholds are not measured on
real traffic (the evaluation sets have no BOLA scenario yet).
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from itertools import pairwise

from tokiwa.detect.base import Detector, register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_api_common import actor_key
from tokiwa.detect.web_common import (
    QUERY,
    HttpView,
    clean_label,
    compile_user_regex,
    get_view,
    rx,
    web_settings,
)
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event, EventKind

_NUM = rx(r"[0-9]{1,20}", "bola.num")
_UUID = rx(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "bola.uuid")
_HEX = rx(r"[0-9a-f]{16,64}", "bola.hex")  # ObjectId (24), hashes, ULID-like lower-case ids
_SAFE = rx(r"[a-z0-9_~.-]{1,40}", "bola.safe")
_ID_PARAM = rx(r"(?:[a-z_-]{0,30}[_-])?id|[a-z]{1,30}id", "bola.id_param")
_NEVER = r"(?!x)x"  # matches nothing: fallback for an invalid bola_exclude_path_regex
_STATE_NS = "web.bola"
MAX_SEGMENTS = 10
MAX_IDS_PER_KEY = 256
MAX_QUERY_IDS = 2
SEQUENTIAL_GAP = 5
SEQUENTIAL_RATIO = 0.7
MIN_DENIED_MIXED = 3
MIN_OK_MIXED = 2
MIN_DENIED_HIGH = 5
# Request headers that carry who the caller is. Sensors mask the values ("[REDACTED:cookie]") but keep the names.
CREDENTIAL_HEADERS = ("authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token")
# Datasets whose sensor always records the credential headers above when they are sent (gate.capture
# PRIORITY_HEADERS), so their absence means the request carried none.
HEADER_COMPLETE_DATASETS = ("gate.",)


@dataclass(slots=True)
class _Seen:
    ts: float
    status: int | None
    num: int | None
    event_id: str
    credential: bool = False


@dataclass(slots=True)
class _Track:
    ids: OrderedDict[str, _Seen] = field(default_factory=OrderedDict)
    alerted_ts: float = 0.0
    alerted_level: int = 0


class _Tracker:
    """LRU of (actor, route) -> recently seen IDs. Created once per detection context."""

    def __init__(self) -> None:
        self.tracks: OrderedDict[str, _Track] = OrderedDict()

    def get(self, key: str, max_tracked: int) -> _Track:
        track = self.tracks.get(key)
        if track is None:
            track = self.tracks[key] = _Track()
            while len(self.tracks) > max_tracked:
                self.tracks.popitem(last=False)
        else:
            self.tracks.move_to_end(key)
        return track


def route_ids(view: HttpView) -> tuple[str, str, int | None] | None:
    """(route template, ID string, numeric value of the last numeric ID) of a request, or None without an ID."""
    parts: list[str] = []
    ids: list[str] = []
    num: int | None = None
    for seg in view.path_clean.strip("/").split("/")[:MAX_SEGMENTS]:
        if not seg:
            continue
        if _NUM.fullmatch(seg):
            parts.append("{n}")
            ids.append(seg)
            num = int(seg)
        elif _UUID.fullmatch(seg) or _HEX.fullmatch(seg):
            parts.append("{id}")
            ids.append(seg)
        elif _SAFE.fullmatch(seg):
            parts.append(seg)
        elif parts and parts[-1] == "{x}":
            continue
        else:
            parts.append("{x}")
    template = "/" + "/".join(parts)
    q = 0
    for t in view.targets:
        if t.location != QUERY or not t.param or q >= MAX_QUERY_IDS:
            continue
        name = t.param.lower()[:40]
        value = t.value.strip()
        if not _ID_PARAM.fullmatch(name) or not value:
            continue
        if _NUM.fullmatch(value):
            template += f"?{name}={{n}}"
            num = int(value)
        elif _UUID.fullmatch(value) or _HEX.fullmatch(value):
            template += f"?{name}={{id}}"
        else:
            continue
        ids.append(value)
        q += 1
    if not ids:
        return None
    return f"{view.method} {template}", "|".join(ids), num


def has_credential(view: HttpView) -> bool:
    return any(view.headers.get(h, "").strip() for h in CREDENTIAL_HEADERS)


def credential_state(event: Event, seen: list[_Seen]) -> str:
    """``present`` / ``absent`` / ``unknown`` for the walk in the window (see the module doc).

    Any request of the window with a credential makes it ``present``: dropping the cookie on the one request that
    crosses a threshold must not lower the result.
    """
    if any(s.credential for s in seen):
        return "present"
    return "absent" if event.dataset.startswith(HEADER_COMPLETE_DATASETS) else "unknown"


def sequential_ratio(seen: list[_Seen]) -> float | None:
    """Share of consecutive (sorted, distinct) numeric IDs that are within SEQUENTIAL_GAP; None when not numeric."""
    nums = sorted({s.num for s in seen if s.num is not None})
    if len(nums) < 0.8 * len(seen) or len(nums) < 2:
        return None
    close = sum(1 for a, b in pairwise(nums) if b - a <= SEQUENTIAL_GAP)
    return close / (len(nums) - 1)


@register_detector
class BolaDetector(Detector):
    id = "web.bola"
    name = "Object ID enumeration (BOLA / IDOR)"
    description = (
        "One actor requested many different object IDs on the same route within a few minutes, a counter walked or "
        "IDs answered with a mix of success and 403 / 404: the probing pattern for broken object-level authorization."
    )
    category = AlertCategory.EXPLOIT_ATTEMPT
    kinds = frozenset({EventKind.HTTP})
    mitre = ("T1190", "T1087")
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        http = event.http
        if http is None or (http.method or "").upper() == "OPTIONS":
            return []
        view = get_view(event, ctx)
        if view is None:
            return []
        found = route_ids(view)
        if found is None:
            return []
        template, id_value, num = found
        cfg = web_settings(ctx.settings)
        if cfg.bola_exclude_path_regex and compile_user_regex(cfg.bola_exclude_path_regex, _NEVER).search(
            view.path_clean[:512]
        ):
            return []
        ts = event.timestamp.timestamp()
        tracker: _Tracker = ctx.state.setdefault(_STATE_NS, "tracker", _Tracker, ttl=86_400.0)
        actor = actor_key(event)
        track = tracker.get(f"{actor}|{template}", cfg.bola_max_tracked)
        ids = track.ids
        ids[id_value] = _Seen(ts, http.status, num, event.id, has_credential(view))
        ids.move_to_end(id_value)
        cutoff = ts - cfg.bola_window_seconds
        while ids and next(iter(ids.values())).ts < cutoff:
            ids.popitem(last=False)
        while len(ids) > MAX_IDS_PER_KEY:
            ids.popitem(last=False)
        n = len(ids)
        if n < cfg.bola_min_ids_mixed:
            return []
        seen = list(ids.values())
        denied_statuses = set(cfg.bola_denied_statuses)
        denied = sum(1 for s in seen if s.status in denied_statuses)
        ok = sum(1 for s in seen if s.status is not None and 200 <= s.status < 300)
        ratio = sequential_ratio(seen)
        sequential = (
            n >= cfg.bola_min_ids and ratio is not None and ratio >= SEQUENTIAL_RATIO
            if ratio is not None
            else n >= 2 * cfg.bola_min_ids
        )
        mixed = denied >= MIN_DENIED_MIXED and ok >= MIN_OK_MIXED
        if not (mixed or sequential):
            return []
        credentials = credential_state(event, seen)
        high = sequential and ratio is not None and denied >= MIN_DENIED_HIGH and credentials == "present"
        level = 3 if high else 2 if mixed else 1
        if level <= track.alerted_level and abs(ts - track.alerted_ts) < cfg.bola_window_seconds:
            return []
        track.alerted_level, track.alerted_ts = level, ts
        sigs = [
            *(["bola.enumeration_mixed"] if mixed else []),
            *(["bola.enumeration_sequential"] if sequential else []),
            *(["bola.unauthenticated"] if credentials == "absent" else []),
        ]
        if credentials == "absent":
            severity = Severity(cfg.bola_unauthenticated_severity)  # info / low / medium, never high
            confidence = 0.55 if severity == Severity.MEDIUM else 0.4
        else:
            severity = Severity.HIGH if high else Severity.MEDIUM
            confidence = 0.8 if high else 0.65 if mixed else 0.55
        nums = [s.num for s in seen if s.num is not None]
        details: dict[str, object] = {
            "signatures": sigs,
            "route": clean_label(template, 200),
            "distinct_ids": n,
            "denied": denied,
            "succeeded": ok,
            "denied_statuses": sorted(denied_statuses),
            "sequential_ratio": None if ratio is None else round(ratio, 2),
            "window_seconds": cfg.bola_window_seconds,
            "actor_unit": actor.split(":", 1)[0],
            "id_range": [min(nums), max(nums)] if nums else None,
            "method": view.method,
            "credentials": credentials,
        }
        entities = view.entities()
        if event.campaign_id:
            entities["campaign"] = event.campaign_id
        fingerprint_actor = f"campaign:{event.campaign_id}" if event.campaign_id else (event.source_ip or "-")
        return [
            self.draft(
                event,
                title=f"{self.name}: {n} distinct IDs on {clean_label(template, 80)} ({denied} denied, {ok} ok)",
                description=self.description,
                severity=severity,
                confidence=confidence,
                evidence=[s.event_id for s in seen[-20:]],
                entities=entities,
                tags=["web", "bola", "idor", *sigs],
                fingerprint=f"{self.id}|{fingerprint_actor}|{clean_label(template, 120)}",
                details=details,
            )
        ]
