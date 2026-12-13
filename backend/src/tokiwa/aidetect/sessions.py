"""In-memory actor-session tracker (bounded, synchronous, no I/O).

Session key = ``source_ip`` + client fingerprint (UA + stable header names, see :mod:`fingerprints`). A session
ends after ``idle_timeout_s`` of *event time* without activity (event time, not wall clock, so replayed datasets
sessionize the same way as live traffic).

Event time is sender-controlled, so the tracker's reference "now" (``max_event_ts``, used for idle expiry) never
runs further ahead than the wall clock plus ``max_future_skew_s`` (audit #19): without that cap, one event dated
2099 made every live session look idle on every flush and silently disabled AI attribution until restart. Ingest
also clamps such timestamps (``tokiwa.api.routes.ingest``); the cap here covers in-process callers as well.
Past-dated (late / re-sent) events are not changed.

Idle expiry is judged per sensor: each ``sensor_id`` keeps its own (capped) high-water mark and a session is idle
relative to the sensor that saw its latest activity. A sensor re-sending an hour-old backlog therefore keeps its
sessions whole instead of having them expired by another sensor's live clock on every flush, and one sensor's clock
cannot expire another sensor's sessions. This is robustness, not an attacker defence (an unbound ingest token can
claim any ``sensor_id``; the wall-clock cap is what bounds a forger). Sessions of a sensor that goes quiet stay live
until that sensor sends again, LRU eviction, or a sensor clock slot is recycled (then the global mark applies).

Bounds (memory is O(max_sessions * max_obs) small records):
- at most ``max_sessions`` live sessions (``detection.max_live_sessions``; dirty evicted sessions are kept until the
  next flush). Eviction is *not* plain LRU (audit #88): a flood of one-request clients from fresh IPs / UAs could
  otherwise push a quiet AI agent's session out and reset its features. Among the least recently used sessions,
  one-request low-score sessions go first; sessions with AI / canary / decoy evidence get a second chance (moved to
  the back) and are evicted only when a bounded scan finds nothing cheaper. See :meth:`SessionTracker._pick_victim`;
- at most ``max_obs`` request observations per session (sliding window — features describe recent behaviour,
  counters such as ``request_count`` are whole-session);
- at most ``max_endpoints`` endpoints remembered for mutation analysis, 10k path hashes for ``unique_paths``;
- at most ``max_carry`` carry-over summaries of ended sessions (ADR-0009 S2, #219), each a handful of counters and
  dropped ``carry_ttl_s`` of event time after the session ended (see :class:`CarrySummary`).

Scores are recomputed once per touched session per batch (not per event). Large sessions receiving a trickle of
events are rescored at most every ``RESCORE_MIN_INTERVAL_S`` and always before persistence.

``ai_score`` is the session's *peak* score and an ``ai_agent`` verdict is sticky: an agent that slows down later
does not lose its attribution. The current-window score is kept in ``features["ai_score_current"]``.
"""

from __future__ import annotations

import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from tokiwa.aidetect.features import RequestObs, SessionExtras, annotate, compute_features, observe_http
from tokiwa.aidetect.fingerprints import ClientFamily, FingerprintInfo, fingerprint_info
from tokiwa.aidetect.scoring import DEFAULT_AI_THRESHOLD, MIN_REQUESTS_FOR_VERDICT, score_features
from tokiwa.schemas.common import ActorType
from tokiwa.schemas.events import Event, EventKind
from tokiwa.util import new_id

RESCORE_BIG_SESSION = 128
RESCORE_MIN_NEW_OBS = 8
RESCORE_MIN_INTERVAL_S = 2.0
MAX_PATH_HASHES = 10_000
RECENT_EVENT_IDS = 64
LLM_APP_FINGERPRINT = "llm_app"
# How far event time may move the tracker's reference clock past the wall clock
# (``detection.max_future_skew_seconds``).
DEFAULT_MAX_FUTURE_SKEW_S = 120.0
# Per-sensor high-water marks kept (LRU); sessions of a recycled sensor use the global mark.
MAX_SENSOR_CLOCKS = 256
# Eviction (audit #88): candidates examined per eviction (bounded work per new session under a flood) and the
# score below which a one-request session is evicted without looking further.
EVICT_SCAN = 128
EVICT_CHEAP_MAX_SCORE = 0.35
# Carry-over (ADR-0009 S2, #219): AI-related evidence counters of an ended session (idle end or eviction) that the next
# session with the same key starts from. Features that feed the score (names as in ``compute_features``); each counter
# is capped so a long-lived key cannot grow the summary or dominate a signal forever.
CARRY_FEATURES = (
    "spec_fetches",
    "ai_ecosystem_probes",
    "adaptive_mutations",
    "attack_requests",
    "nl_attack_payloads",
)
CARRY_COUNTER_CAP = 64
# The inherited counters count only once the new session has this many requests of its own. A client that comes back
# with one harmless request (a different user behind the same address and client fingerprint, #49) must not inherit
# an AI verdict from the counters alone: measured on the unit test, 1 request + counters gave ai_score 0.89, 0.06 without.
CARRY_MIN_OWN_REQUESTS = 3
DEFAULT_CARRY_TTL_S = 4 * 3600.0


@dataclass(slots=True)
class CarrySummary:
    """What a new session inherits from the ended session with the same key (``ip|fingerprint``).

    Only evidence counters (``CARRY_FEATURES``, canary / decoy contact) and the peak score as information: the new
    session's score is recomputed from its own requests plus these counters, never copied (a different user behind
    the same address and client fingerprint must not inherit a verdict, #49). Timing features are not carried.
    """

    last_seen: float  # event time the ended session was last active
    counts: dict[str, int]
    canary_hits: int = 0
    decoy_hits: int = 0
    peak_score: float = 0.0
    requests: int = 0
    sessions: int = 1  # how many ended sessions the summary folds together


@dataclass(slots=True)
class LiveSession:
    id: str
    key: str
    source_ip: str
    fp: FingerprintInfo
    user_agent: str | None
    first_seen: datetime
    last_seen: datetime
    max_obs: int
    request_count: int = 0
    error_count: int = 0
    path_hashes: set[int] = field(default_factory=set)
    obs: deque[RequestObs] = field(default_factory=deque)
    last_by_endpoint: OrderedDict[str, RequestObs] = field(default_factory=OrderedDict)
    recent_event_ids: deque[str] = field(default_factory=lambda: deque(maxlen=RECENT_EVENT_IDS))
    extras: SessionExtras = field(default_factory=SessionExtras)
    features: dict[str, Any] = field(default_factory=dict)
    ai_score: float = 0.0  # peak
    ai_score_current: float = 0.0
    classification: ActorType = ActorType.UNKNOWN
    indicators: list[dict[str, Any]] = field(default_factory=list)
    version: int = 0
    dirty: bool = True
    stale: bool = False
    new_since_rescore: int = 0
    last_rescore_mono: float = 0.0
    sensor: str = ""  # sensor that observed the latest activity (its clock decides idle expiry)
    carry: CarrySummary | None = None  # inherited from the previous session of the key (ADR-0009 S2)
    window_counts: dict[str, int] = field(default_factory=dict)  # CARRY_FEATURES of this session's own window

    @property
    def unique_paths(self) -> int:
        return len(self.path_hashes)


@dataclass(frozen=True, slots=True)
class SessionSnapshot:
    """Persistable view (matches ``ActorSessionRow`` minus ``incident_id``, which correlate owns)."""

    id: str
    source_ip: str
    client_fingerprint: str
    user_agent: str | None
    first_seen: datetime
    last_seen: datetime
    request_count: int
    error_count: int
    unique_paths: int
    features: dict[str, Any]
    ai_score: float
    classification: str

    @classmethod
    def of(cls, s: LiveSession) -> SessionSnapshot:
        return cls(
            id=s.id,
            source_ip=s.source_ip,
            client_fingerprint=s.fp.fingerprint,
            user_agent=s.user_agent[:1024] if s.user_agent else None,
            first_seen=s.first_seen,
            last_seen=s.last_seen,
            request_count=s.request_count,
            error_count=s.error_count,
            unique_paths=s.unique_paths,
            features=s.features,
            ai_score=s.ai_score,
            classification=str(s.classification),
        )


def _apply_carry(feats: dict[str, Any], carry: CarrySummary) -> None:
    """Add the inherited evidence counters to this session's own features (before scoring)."""
    added = {}
    for k in CARRY_FEATURES:
        extra = carry.counts.get(k, 0)
        if extra:
            feats[k] = int(feats.get(k) or 0) + extra
            added[k] = extra
    feats["carried"] = {
        **added,
        "sessions": carry.sessions,
        "requests": carry.requests,
        "peak_score": carry.peak_score,
    }


class SessionTracker:
    def __init__(
        self,
        *,
        idle_timeout_s: float = 1800.0,
        threshold: float = DEFAULT_AI_THRESHOLD,
        max_sessions: int = 4096,
        max_obs: int = 256,
        max_endpoints: int = 128,
        max_future_skew_s: float = DEFAULT_MAX_FUTURE_SKEW_S,
        carry_ttl_s: float = DEFAULT_CARRY_TTL_S,
        max_carry: int | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.idle_timeout_s = float(idle_timeout_s)
        self.threshold = threshold
        self.max_sessions = max_sessions
        self.max_obs = max_obs
        self.max_endpoints = max_endpoints
        self.max_future_skew_s = max(0.0, float(max_future_skew_s))
        self.carry_ttl_s = max(0.0, float(carry_ttl_s))  # 0 = no carry-over
        self.max_carry = max(0, max_sessions if max_carry is None else int(max_carry))
        self._clock = clock  # wall clock in epoch seconds (injectable for tests)
        self._by_key: OrderedDict[str, LiveSession] = OrderedDict()
        self._by_id: dict[str, LiveSession] = {}
        self._by_ip: dict[str, set[str]] = {}
        self._pending: dict[str, SessionSnapshot] = {}
        # Summaries of ended sessions by session key, oldest first; consumed when the key opens a new session.
        self._carry: OrderedDict[str, CarrySummary] = OrderedDict()
        # Reference "now" for idle expiry: max event time, capped at wall clock + skew; global and per sensor.
        self.max_event_ts = 0.0
        self._sensor_ts: OrderedDict[str, float] = OrderedDict()
        self.significant_change = False
        self.stats = {
            "created": 0,
            "evicted": 0,
            # evictions that had to drop a session with >= MIN_REQUESTS_FOR_VERDICT requests or AI/decoy evidence
            "evicted_valuable": 0,
            "expired": 0,
            "rescored": 0,
            "future_capped": 0,
            "carry_saved": 0,
            "carry_applied": 0,
        }

    # ------------------------------------------------------------------ lookup
    def __len__(self) -> int:
        return len(self._by_key)

    def get(self, session_id: str | None) -> LiveSession | None:
        return self._by_id.get(session_id) if session_id else None

    def sessions(self) -> list[LiveSession]:
        return list(self._by_key.values())

    @property
    def dirty_count(self) -> int:
        return len(self._pending) + sum(1 for s in self._by_key.values() if s.dirty)

    # ------------------------------------------------------------------ lifecycle
    def _create(self, key: str, ip: str, fp: FingerprintInfo, ua: str | None, ts: datetime) -> LiveSession:
        s = LiveSession(
            id=new_id(),
            key=key,
            source_ip=ip,
            fp=fp,
            user_agent=ua,
            first_seen=ts,
            last_seen=ts,
            max_obs=self.max_obs,
        )
        s.obs = deque(maxlen=self.max_obs)
        self._take_carry(s)
        self._by_key[key] = s
        self._by_id[s.id] = s
        self._by_ip.setdefault(ip, set()).add(key)
        self.stats["created"] += 1
        while len(self._by_key) > self.max_sessions:
            # ``s`` has no requests counted yet (the caller observes the event after creation): never pick it.
            victim = self._pick_victim(exclude=s)
            if victim is None:
                break
            if self._protected(victim) or victim.request_count >= MIN_REQUESTS_FOR_VERDICT:
                self.stats["evicted_valuable"] += 1
            self._finalize(victim)
            self.stats["evicted"] += 1
        return s

    def _protected(self, s: LiveSession) -> bool:
        """Sessions carrying evidence that is expensive to rebuild: AI verdict / score, canary or decoy contact."""
        return (
            s.classification == ActorType.AI_AGENT
            or s.ai_score >= self.threshold
            or s.extras.canary_hits > 0
            or s.extras.decoy_hits > 0
        )

    def _pick_victim(self, exclude: LiveSession) -> LiveSession | None:
        """Choose a session to evict, oldest first but cheapest first (audit #88).

        Walks the LRU order from the oldest entry, examining at most ``EVICT_SCAN`` sessions:
        - the first one-request session with a low score is evicted at once (plain LRU while the oldest is cheap);
        - protected sessions (:meth:`_protected`) get a second chance: they are moved to the back of the LRU, so a
          flood of fresh one-request clients cannot push a quiet AI agent out (it still ends by idle expiry);
        - otherwise the least valuable examined session goes: fewest requests (capped at the verdict minimum),
          then lowest score, then oldest. Only when every examined session is protected is one of them evicted.
        """
        best: LiveSession | None = None
        best_rank: tuple[int, float] | None = None
        fallback: LiveSession | None = None
        second_chance: list[LiveSession] = []
        examined = 0
        for cand in self._by_key.values():
            if examined >= EVICT_SCAN:
                break
            if cand is exclude:
                continue
            examined += 1
            if self._protected(cand):
                if fallback is None or cand.ai_score < fallback.ai_score:
                    fallback = cand
                second_chance.append(cand)
                continue
            if cand.request_count <= 1 and cand.ai_score < EVICT_CHEAP_MAX_SCORE:
                best = cand
                break
            rank = (min(cand.request_count, MIN_REQUESTS_FOR_VERDICT), cand.ai_score)
            if best_rank is None or rank < best_rank:
                best, best_rank = cand, rank
        victim = best or fallback
        for cand in second_chance:
            if cand is not victim:
                self._by_key.move_to_end(cand.key)
        return victim

    def _finalize(self, s: LiveSession) -> None:
        if s.dirty or s.stale:
            if s.stale or s.new_since_rescore:
                self._rescore(s, force=True)
            self._pending[s.id] = SessionSnapshot.of(s)
        self._save_carry(s)
        self._by_key.pop(s.key, None)
        self._by_id.pop(s.id, None)
        keys = self._by_ip.get(s.source_ip)
        if keys is not None:
            keys.discard(s.key)
            if not keys:
                self._by_ip.pop(s.source_ip, None)

    # ------------------------------------------------------------------ carry-over (ADR-0009 S2, #219)
    def _save_carry(self, s: LiveSession) -> None:
        """Keep a bounded summary of an ended session's AI-related evidence for its key's next session."""
        if self.carry_ttl_s <= 0 or self.max_carry <= 0:
            return
        prev = s.carry
        counts = {
            k: min(CARRY_COUNTER_CAP, s.window_counts.get(k, 0) + (prev.counts.get(k, 0) if prev else 0))
            for k in CARRY_FEATURES
        }
        canary, decoy = (
            s.extras.canary_hits,
            s.extras.decoy_hits,
        )  # already include what the session inherited
        if not (any(counts.values()) or canary or decoy):
            self._carry.pop(s.key, None)
            return
        self._carry.pop(s.key, None)
        self._carry[s.key] = CarrySummary(
            last_seen=s.last_seen.timestamp(),
            counts=counts,
            canary_hits=canary,
            decoy_hits=decoy,
            peak_score=round(max(s.ai_score, prev.peak_score if prev else 0.0), 4),
            requests=min(10_000_000, s.request_count + (prev.requests if prev else 0)),
            sessions=min(1000, 1 + (prev.sessions if prev else 0)),
        )
        self.stats["carry_saved"] += 1
        while len(self._carry) > self.max_carry:
            self._carry.popitem(last=False)

    def _take_carry(self, s: LiveSession) -> None:
        """Seed a new session from the summary of the previous session with its key (consumed: one successor)."""
        summary = self._carry.pop(s.key, None)
        if summary is None or self.carry_ttl_s <= 0:
            return
        if s.first_seen.timestamp() - summary.last_seen > self.carry_ttl_s:
            return
        s.carry = summary
        s.extras.canary_hits = summary.canary_hits
        s.extras.decoy_hits = summary.decoy_hits
        self.stats["carry_applied"] += 1

    def _expire_carry(self) -> None:
        if not self._carry:
            return
        cutoff = self.max_event_ts - self.carry_ttl_s
        while self._carry:
            key, summary = next(iter(self._carry.items()))
            if summary.last_seen >= cutoff:
                break
            del self._carry[key]

    def _advance_clock(self, ts: float, ceiling: float, sensor: str) -> None:
        """Move the reference clocks forward, never past ``ceiling`` (wall clock + allowed future skew)."""
        if ts > ceiling:
            ts = ceiling
            self.stats["future_capped"] += 1
        if ts > self.max_event_ts:
            self.max_event_ts = ts
        clocks = self._sensor_ts
        cur = clocks.get(sensor)
        if cur is None:
            clocks[sensor] = ts
            if len(clocks) > MAX_SENSOR_CLOCKS:
                clocks.popitem(last=False)
        else:
            if ts > cur:
                clocks[sensor] = ts
            clocks.move_to_end(sensor)

    def reference_ts(self, sensor: str) -> float:
        """Event-time "now" of ``sensor`` (global mark when the sensor is unknown or its slot was recycled)."""
        return self._sensor_ts.get(sensor, self.max_event_ts)

    def expire_idle(self) -> int:
        idle = self.idle_timeout_s
        expired = [
            s for s in self._by_key.values() if s.last_seen.timestamp() < self.reference_ts(s.sensor) - idle
        ]
        for s in expired:
            self._finalize(s)
        self.stats["expired"] += len(expired)
        self._expire_carry()
        return len(expired)

    # ------------------------------------------------------------------ observation
    def _session_for_http(self, e: Event) -> LiveSession | None:
        ip = e.source_ip
        h = e.http
        if not ip or h is None:
            return None
        ua = h.user_agent or (h.headers or {}).get("user-agent")
        fp = fingerprint_info(ua, h.headers, scheme=h.scheme, header_order=h.header_order)
        key = f"{ip}|{fp.fingerprint}"
        s = self._by_key.get(key)
        ts = e.timestamp
        if s is not None and ts.timestamp() - s.last_seen.timestamp() > self.idle_timeout_s:
            self._finalize(s)
            s = None
        if s is None:
            s = self._create(key, ip, fp, ua, ts)
        else:
            self._by_key.move_to_end(key)
            if fp.anomalies != s.fp.anomalies and len(fp.anomalies) > len(s.fp.anomalies):
                s.fp = fp  # richer header capture later in the session
        return s

    def _recent_for_ip(self, ip: str, ts: float) -> LiveSession | None:
        best: LiveSession | None = None
        for key in self._by_ip.get(ip, ()):
            s = self._by_key.get(key)
            if s is None or ts - s.last_seen.timestamp() > self.idle_timeout_s:
                continue
            if best is None or s.last_seen > best.last_seen:
                best = s
        return best

    def _add_obs(self, s: LiveSession, o: RequestObs) -> None:
        prev = s.last_by_endpoint.get(o.endpoint)
        annotate(prev, o)
        if prev is not None:
            prev.payload_sig = ""  # only the latest request per endpoint needs its payload signature
        s.last_by_endpoint[o.endpoint] = o
        s.last_by_endpoint.move_to_end(o.endpoint)
        while len(s.last_by_endpoint) > self.max_endpoints:
            _, dropped = s.last_by_endpoint.popitem(last=False)
            dropped.payload_sig = ""
        if s.obs and o.t < s.obs[-1].t:
            # late event: insert in time order (scan a few positions from the end; otherwise append)
            idx = len(s.obs)
            steps = 0
            while idx > 0 and s.obs[idx - 1].t > o.t and steps < 16:
                idx -= 1
                steps += 1
            if len(s.obs) == s.obs.maxlen and idx == 0:
                return  # older than everything in a full window
            if len(s.obs) == s.obs.maxlen:
                s.obs.popleft()
                idx -= 1
            s.obs.insert(max(idx, 0), o)
        else:
            s.obs.append(o)

    def _observe_http(self, e: Event) -> LiveSession | None:
        s = self._session_for_http(e)
        if s is None:
            return None
        e.session_id = s.id
        h = e.http
        assert h is not None
        if e.timestamp >= s.last_seen:
            s.last_seen = e.timestamp
            s.sensor = e.sensor_id or ""
        s.request_count += 1
        if h.status is not None and h.status >= 400:
            s.error_count += 1
        if len(s.path_hashes) < MAX_PATH_HASHES:
            s.path_hashes.add(hash((h.path or "/").split("?", 1)[0]))
        o = observe_http(e)
        if o is not None:
            self._add_obs(s, o)
        s.recent_event_ids.append(e.id)
        s.dirty = True
        s.new_since_rescore += 1
        return s

    def _observe_other(self, e: Event) -> LiveSession | None:
        ip = e.source_ip
        if not ip:
            return None
        ts = e.timestamp
        s = self._recent_for_ip(ip, ts.timestamp())
        if s is None and e.kind == EventKind.LLM_APP:
            key = f"{ip}|{LLM_APP_FINGERPRINT}"
            s = self._by_key.get(key)
            if s is not None and ts.timestamp() - s.last_seen.timestamp() > self.idle_timeout_s:
                self._finalize(s)
                s = None
            if s is None:
                fp = FingerprintInfo(LLM_APP_FINGERPRINT, ClientFamily.UNKNOWN, None, False, (), (), ())
                s = self._create(key, ip, fp, None, ts)
        if s is None:
            return None
        e.session_id = s.id
        if ts >= s.last_seen:
            s.last_seen = ts
            s.sensor = e.sensor_id or ""
        if e.kind == EventKind.DECEPTION:
            kind = (e.deception.asset_kind if e.deception else None) or "unknown"
            # A served canary route is decisive only for a deliberate canary-header follow: a link or an <img>
            # makes anyone fetch the canary path / pages (audit #133; owner: deception module).
            from tokiwa.deception.provenance import decisive_canary_hit

            if kind == "ai_canary" and decisive_canary_hit(e):
                s.extras.canary_hits += 1
            else:
                s.extras.decoy_hits += 1
            if len(s.extras.deception_kinds) < 16:
                s.extras.deception_kinds.append(kind)
        elif e.kind == EventKind.LLM_APP:
            s.extras.llm_app_prompts += 1
        s.recent_event_ids.append(e.id)
        s.dirty = True
        s.new_since_rescore += 1
        return s

    def observe_batch(self, events: Iterable[Event]) -> list[LiveSession]:
        """Assign ``session_id`` to every event that has a source IP and rescore touched sessions once."""
        evs = list(events)
        self.significant_change = False
        touched: dict[str, LiveSession] = {}
        # HTTP first (they create sessions), then other kinds that attach to the most recent session of the IP.
        http = sorted((e for e in evs if e.kind == EventKind.HTTP), key=lambda e: e.timestamp)
        other = sorted((e for e in evs if e.kind != EventKind.HTTP), key=lambda e: e.timestamp)
        ceiling = self._clock() + self.max_future_skew_s
        for e in http:
            self._advance_clock(e.timestamp.timestamp(), ceiling, e.sensor_id or "")
            s = self._observe_http(e)
            if s is not None:
                touched[s.id] = s
        for e in other:
            self._advance_clock(e.timestamp.timestamp(), ceiling, e.sensor_id or "")
            s = self._observe_other(e)
            if s is not None:
                touched[s.id] = s
        for s in touched.values():
            if s.id in self._by_id:  # may have been evicted within this batch
                self._rescore(s)
        return [s for s in touched.values() if s.id in self._by_id]

    # ------------------------------------------------------------------ scoring
    def _tool_fingerprints(self, s: LiveSession) -> int:
        fps: set[str] = set()
        ref = s.last_seen.timestamp()
        for key in self._by_ip.get(s.source_ip, ()):
            o = self._by_key.get(key)
            if o is None or abs(ref - o.last_seen.timestamp()) > self.idle_timeout_s:
                continue
            if (
                o.fp.family not in (ClientFamily.BROWSER, ClientFamily.BOT)
                and o.fp.fingerprint != LLM_APP_FINGERPRINT
            ):
                fps.add(o.fp.fingerprint)
        return max(1, len(fps))

    def _rescore(self, s: LiveSession, *, force: bool = False) -> None:
        now = time.monotonic()
        if (
            not force
            and len(s.obs) >= RESCORE_BIG_SESSION
            and s.new_since_rescore < RESCORE_MIN_NEW_OBS
            and now - s.last_rescore_mono < RESCORE_MIN_INTERVAL_S
        ):
            s.stale = True
            return
        s.extras.ip_tool_fingerprints = self._tool_fingerprints(s)
        s.extras.request_count_total = s.request_count
        s.extras.unique_paths_total = s.unique_paths
        feats = compute_features(list(s.obs), fp=s.fp, extras=s.extras)
        s.window_counts = {k: int(feats.get(k) or 0) for k in CARRY_FEATURES}
        if s.carry is not None and len(s.obs) >= CARRY_MIN_OWN_REQUESTS:
            _apply_carry(feats, s.carry)
        res = score_features(feats, threshold=self.threshold)
        prev_cls = s.classification
        s.ai_score_current = res.ai_score
        if res.ai_score >= s.ai_score:
            s.ai_score = res.ai_score
            s.indicators = res.indicators
        cls = ActorType.AI_AGENT if s.ai_score >= self.threshold else res.classification
        s.classification = cls
        feats.update(res.as_features())
        feats["ai_score_current"] = res.ai_score
        feats["ai_score_peak"] = s.ai_score
        feats["request_count_total"] = s.request_count
        feats["unique_paths_total"] = s.unique_paths
        if s.ai_score > res.ai_score + 0.1:
            feats["peak_indicators"] = s.indicators
        s.features = feats
        s.version += 1
        s.dirty = True
        s.stale = False
        s.new_since_rescore = 0
        s.last_rescore_mono = now
        self.stats["rescored"] += 1
        if cls != prev_cls:
            self.significant_change = True

    # ------------------------------------------------------------------ persistence hand-off
    def drain_dirty(self) -> list[SessionSnapshot]:
        """Snapshots of everything that changed since the last drain (rescoring stale sessions first)."""
        self.expire_idle()
        out = dict(self._pending)
        self._pending.clear()
        for s in self._by_key.values():
            if s.stale:
                self._rescore(s, force=True)
            if s.dirty:
                out[s.id] = SessionSnapshot.of(s)
                s.dirty = False
        return list(out.values())

    def requeue(self, snaps: Iterable[SessionSnapshot]) -> None:
        """Put snapshots back after a failed persistence attempt (newer live state wins)."""
        for snap in snaps:
            live = self._by_id.get(snap.id)
            if live is not None:
                live.dirty = True
            else:
                self._pending.setdefault(snap.id, snap)


_current: SessionTracker | None = None


def current_tracker() -> SessionTracker | None:
    """The tracker owned by the active sessionizer enricher (``None`` when the sessionizer is not loaded)."""
    return _current


def set_current_tracker(tracker: SessionTracker | None) -> None:
    global _current
    _current = tracker
