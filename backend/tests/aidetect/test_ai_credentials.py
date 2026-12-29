"""ADR-0009 S3: people behind one address told apart by their credential, and why that is no way out for an agent."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from datetime import timedelta

import httpx
import pytest

from tokiwa.aidetect import credentials as cr
from tokiwa.aidetect.detectkit import event_actor_key
from tokiwa.aidetect.features import SessionExtras, observe_http
from tokiwa.aidetect.sessions import MAX_ADDRESSES, LiveSession, SessionTracker, set_current_tracker
from tokiwa.api.routes import ingest
from tokiwa.config import Settings
from tokiwa.credential_ref import CREDENTIAL_LABEL, TRUST_LABEL, TRUST_LOW, trusted_ref
from tokiwa.deception.honey_label import HONEY_LABEL
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.detectors.ai_agent_session import AIAgentSessionDetector
from tokiwa.detect.detectors.ai_semantic_recon import SemanticReconDetector
from tokiwa.detect.detectors.web_bola import BolaDetector
from tokiwa.enrich.campaign import CampaignEnricher
from tokiwa.schemas.events import Event, EventKind

from . import synth

NAT = "198.51.100.40"


def ref(name: object) -> str:
    return f"cookie:{abs(hash(('credential', name))) % 16**16:016x}"


def labelled(events: Iterable[Event], pick: Callable[[int], object]) -> list[Event]:
    """Copies of ``events``; ``pick(i)`` names the credential of the i-th one (None = without a credential)."""
    out = []
    for i, e in enumerate(events):
        name = pick(i)
        labels = {k: v for k, v in e.labels.items() if k != CREDENTIAL_LABEL}
        out.append(
            e.model_copy(
                update={"labels": labels | ({CREDENTIAL_LABEL: ref(name)} if name is not None else {})}
            )
        )
    return out


def script(
    n: int, *, start: float = 0.0, every: float = 20.0, ip: str = NAT, path: str = "/api/v1/items/{}"
) -> list[Event]:
    """``n`` harmless, accepted requests of a script."""
    b = synth._Builder(ip, synth.library_headers(synth.HTTPX_UA), seed=1)
    b.t += timedelta(seconds=start)
    for i in range(n):
        b.req(path.format(i % 3))
        b.t += timedelta(seconds=every)
    return b.events


def deception(like: Event, *, label: str | None = None) -> Event:
    return Event(
        timestamp=like.timestamp,
        kind=EventKind.DECEPTION,
        dataset="gate.deception",
        source=like.source,
        deception={"asset_kind": "decoy_path"},  # type: ignore[arg-type]
        labels={CREDENTIAL_LABEL: label} if label else {},
    )


def shared_of(tr: SessionTracker) -> LiveSession:
    (s,) = [s for s in tr.sessions() if s.credential is None]
    return s


def own_of(tr: SessionTracker, name: object) -> LiveSession | None:
    return next((s for s in tr.sessions() if s.credential == ref(name)), None)


@pytest.fixture(autouse=True)
def _no_current_tracker() -> Iterator[None]:
    yield
    set_current_tracker(None)


# ------------------------------------------------------------------------------------------ the label is not trusted


def test_only_a_gate_with_the_gate_scope_can_name_a_credential() -> None:
    assert (TRUST_LABEL, TRUST_LOW) == (
        ingest.LABEL_TRUST,
        ingest.TRUST_LOW,
    )  # copies, so ingest is not imported
    good = {CREDENTIAL_LABEL: ref("a")}
    assert trusted_ref("gate.http", good) == ref("a")
    assert trusted_ref("gate.deception", good) == ref("a")
    assert trusted_ref("nginx.access", good) is None
    assert trusted_ref("gate.http", good | {TRUST_LABEL: TRUST_LOW}) is None
    for bad in (
        "",
        "cookie:",
        "cookie:ABCDEF0123456789",
        ref("a") + "0",
        "jwt:0123456789abcdef",
        ref("a") + "\n",
    ):
        assert trusted_ref("gate.http", {CREDENTIAL_LABEL: bad}) is None, bad


def test_untrusted_labels_change_nothing() -> None:
    a = labelled(script(8), lambda i: "a")
    b = labelled(script(8, start=5), lambda i: "b")
    for e in a + b:
        e.labels[TRUST_LABEL] = TRUST_LOW
    tr = SessionTracker()
    tr.observe_batch(a + b)
    assert len(tr) == 1 and len({e.session_id for e in a + b}) == 1
    assert "credentials" not in shared_of(tr).features


# ------------------------------------------------------------------------------------------------- telling them apart


def test_one_credential_changes_nothing_but_the_count() -> None:
    agent = synth.ai_agent(seed=1)
    plain, with_ref = SessionTracker(), SessionTracker()
    plain.observe_batch(labelled(agent, lambda i: None))
    with_ref.observe_batch(labelled(agent, lambda i: "a"))
    p, w = shared_of(plain), shared_of(with_ref)
    assert len(with_ref) == 1
    assert (w.ai_score, w.classification, w.request_count) == (p.ai_score, p.classification, p.request_count)
    counts = w.features.pop("credentials")
    assert counts == {"seen": 1, "max_addresses": 1, "judged_apart": False, "own_sessions": 0}
    assert w.features == p.features


def test_a_credential_in_good_standing_gets_its_own_session() -> None:
    a = labelled(script(10), lambda i: "a")
    b = labelled(script(10, start=5), lambda i: "b")
    tr = SessionTracker()
    for e in sorted(a + b, key=lambda e: e.timestamp):
        tr.observe_batch([e])
    shared, own_a, own_b = shared_of(tr), own_of(tr, "a"), own_of(tr, "b")
    assert own_a is not None and own_b is not None and tr.stats["own_sessions"] == 2
    # The first requests stay where they were counted (the database is not rewritten), the later ones are apart.
    assert [e.session_id for e in a] == [shared.id] * 4 + [own_a.id] * 6
    assert [e.session_id for e in b] == [shared.id] * 4 + [own_b.id] * 6
    assert (shared.request_count, own_a.request_count, own_b.request_count) == (8, 6, 6)
    assert own_a.features["n_requests"] == 10  # judged on all of its requests, also the first four
    assert len(shared.obs) == 20  # the shared session goes on seeing everything
    assert own_a.features["credentials"] == {
        "seen": 1,
        "max_addresses": 1,
        "shared_session": shared.id,
        "returned": False,
    }
    assert shared.features["credentials"]["seen"] == 2


def test_a_single_accepted_credential_stays_in_the_shared_session() -> None:
    """Nobody to be told apart from: refused credentials are not other people."""
    a = labelled(script(12), lambda i: "a")
    refused = labelled(script(6, start=3), lambda i: f"guess-{i}")
    for e in refused:
        assert e.http is not None
        e.http = e.http.model_copy(update={"status": 401})
    tr = SessionTracker()
    tr.observe_batch(sorted(a + refused, key=lambda e: e.timestamp))
    assert len(tr) == 1 and tr.stats["own_sessions"] == 0


def test_the_features_hold_counts_and_never_a_reference() -> None:
    a, b = labelled(script(9), lambda i: "a"), labelled(script(9, start=5), lambda i: "b")
    elsewhere = labelled(script(6, start=300, ip="203.0.113.77"), lambda i: "a")
    tr = SessionTracker()
    tr.observe_batch(a + b)
    tr.observe_batch(elsewhere)
    text = json.dumps([s.features for s in tr.sessions()])
    assert ref("a").split(":")[1] not in text and ref("b").split(":")[1] not in text
    far = next(s for s in tr.sessions() if s.source_ip == "203.0.113.77")
    assert far.features["credentials"]["max_addresses"] == 2  # the same credential from two addresses


def test_a_request_like_somebody_elses_is_not_a_reaction_to_it() -> None:
    """Two people search for similar things in turn: judged apart, neither changed what the other one had sent."""
    b = synth._Builder(NAT, synth.library_headers(synth.HTTPX_UA), seed=1)
    for i in range(16):
        b.req("/api/v1/search", query=f"q=red+shoes+size+{30 + i}&page=1", status=200 if i % 4 else 500)
        b.wait(2, 5)
    together, apart = SessionTracker(), SessionTracker()
    together.observe_batch(labelled(b.events, lambda i: None))
    apart.observe_batch(labelled(b.events, lambda i: i % 2))
    count = (
        shared_of(together).features["adaptive_mutations"]
        + shared_of(together).features["reflexive_mutations"]
    )
    assert count > 0  # one client that refines its request, as far as the tracker can tell
    for s in apart.sessions():
        assert s.features["adaptive_mutations"] + s.features["reflexive_mutations"] == 0
    # The shared session itself still has the relation, for the day somebody attacks.
    assert any(o.is_variant for o in shared_of(apart).obs)


# ----------------------------------------------------------------------------------------------- no way out for agents


def _warm_up(events: list[Event], harmless: int, real: int) -> list[Event]:
    """A new credential for every ``real`` requests, first used for ``harmless`` ones that the site accepts."""
    out: list[Event] = []
    shift = 0.0
    for k in range(0, len(events), real):
        first = events[k]
        assert first.http is not None
        for j in range(harmless):
            http = first.http.model_copy(
                update={
                    "method": "GET",
                    "path": f"/api/v1/items/{j}",
                    "query": None,
                    "request_body": None,
                    "status": 200,
                }
            )
            out.append(
                first.model_copy(
                    update={
                        "id": f"warm-{k}-{j}",
                        "http": http,
                        "timestamp": first.timestamp + timedelta(seconds=shift + 2.0 * j),
                        "labels": {CREDENTIAL_LABEL: ref(k)},
                    }
                )
            )
        shift += 2.0 * harmless
        out += [
            e.model_copy(
                update={
                    "timestamp": e.timestamp + timedelta(seconds=shift),
                    "labels": {CREDENTIAL_LABEL: ref(k)},
                }
            )
            for e in events[k : k + real]
        ]
    return out


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize(
    "rotate",
    [
        lambda evs: labelled(evs, lambda i: i),
        lambda evs: labelled(evs, lambda i: i // 4),
        lambda evs: labelled(evs, lambda i: i // 10),
        lambda evs: labelled(evs, lambda i: i % 2),
        lambda evs: labelled(evs, lambda i: i % 3),
        lambda evs: _warm_up(evs, 5, 1),
        lambda evs: _warm_up(evs, 5, 3),
    ],
    ids=["every-request", "every-4", "every-10", "2-in-turn", "3-in-turn", "5-harmless-1", "5-harmless-3"],
)
def test_an_agent_gains_nothing_by_changing_its_credential(
    seed: int, rotate: Callable[[list[Event]], list[Event]]
) -> None:
    events = rotate(synth.ai_agent(seed=seed))
    without = SessionTracker()
    for e in labelled(events, lambda i: None):
        without.observe_batch([e])
    tr = SessionTracker()
    for e in events:
        tr.observe_batch([e])
    expected = shared_of(without)
    shared = max((s for s in tr.sessions() if s.credential is None), key=lambda s: s.ai_score)
    assert shared.classification == expected.classification
    assert shared.ai_score == pytest.approx(expected.ai_score, abs=0.02)
    if shared.judged_whole:
        assert shared.ai_score_current == pytest.approx(expected.ai_score_current, abs=1e-9)


def test_a_suspicious_request_ends_the_own_session_for_good() -> None:
    a = labelled(script(8), lambda i: "a")
    b = labelled(script(20, start=5), lambda i: "b")
    attack = labelled(script(1, start=170, path="/api/v1/items/1' OR '1'='1"), lambda i: "a")
    later = labelled(script(8, start=180), lambda i: "a")
    tr = SessionTracker()
    tr.observe_batch(a + b[:8])
    own = own_of(tr, "a")
    assert own is not None
    tr.observe_batch(attack)
    shared = shared_of(tr)
    assert attack[0].session_id == shared.id and own_of(tr, "a") is None and tr.get(own.id) is None
    tr.observe_batch(sorted(later + b[8:], key=lambda e: e.timestamp))
    assert {e.session_id for e in later} == {shared.id}  # it never gets another one
    assert own_of(tr, "b") is not None and {e.session_id for e in b[8:]} == {own_of(tr, "b").id}  # type: ignore[union-attr]
    row = next(s for s in tr.drain_dirty() if s.id == own.id)
    assert row.features["credentials"]["returned"] is True and row.request_count == 4
    assert tr.stats["own_returned"] == 1
    assert shared.judged_whole and shared.features["n_requests"] == len(shared.obs) == 8 + 20 + 1 + 8


def test_a_decoy_ends_the_own_session_and_the_shared_one_is_judged_as_a_whole() -> None:
    for trap in ("deception event", "honey label"):
        a, b = labelled(script(8), lambda i: "a"), labelled(script(8, start=5), lambda i: "b")
        tr = SessionTracker()
        tr.observe_batch(a + b)
        assert own_of(tr, "a") is not None and not shared_of(tr).judged_whole
        (hit,) = labelled(script(1, start=200), lambda i: "a")
        if trap == "honey label":
            hit.labels[HONEY_LABEL] = "asset1:api_key@header:authorization"
            tr.observe_batch([hit])
        else:
            tr.observe_batch([hit, deception(hit, label=ref("a"))])
        assert own_of(tr, "a") is None, trap
        assert own_of(tr, "b") is not None, trap  # somebody else
        assert shared_of(tr).judged_whole, trap


def test_a_decoys_value_counts_without_a_credential_too() -> None:
    a, b = labelled(script(8), lambda i: "a"), labelled(script(8, start=5), lambda i: "b")
    tr = SessionTracker()
    tr.observe_batch(a + b)
    assert not shared_of(tr).judged_whole
    (hit,) = labelled(script(1, start=200), lambda i: None)
    hit.labels[HONEY_LABEL] = "asset1:api_key@query:key"
    tr.observe_batch([hit])
    assert shared_of(tr).judged_whole
    assert own_of(tr, "a") is not None and own_of(tr, "b") is not None  # nobody knows which of them it was


def test_a_client_that_says_it_is_an_ai_agent_is_judged_as_a_whole() -> None:
    b = synth._Builder(NAT, synth.library_headers("Claude-User/1.0"), seed=1)
    for _ in range(20):
        b.req("/api/v1/items/1")
        b.wait(1, 3)
    tr = SessionTracker()
    tr.observe_batch(labelled(b.events, lambda i: i % 3))
    s = shared_of(tr)
    assert s.fp.ai_declared and s.judged_whole and s.features["n_requests"] == 20


@pytest.mark.parametrize(
    ("extras", "carried"),
    [
        (SessionExtras(canary_hits=1), None),
        (SessionExtras(decoy_hits=1), None),
        (SessionExtras(), {"attack_requests": 1}),
        (SessionExtras(), {"nl_attack_payloads": 2}),
        (SessionExtras(), {"ai_ecosystem_probes": 1}),
    ],
)
def test_evidence_that_somebody_hostile_is_there(
    extras: SessionExtras, carried: dict[str, int] | None
) -> None:
    obs = [observe_http(e) for e in script(3)]
    assert cr.is_hostile([o for o in obs if o], extras, carried)


def test_what_ordinary_clients_do_is_not_hostile() -> None:
    """A contract test starts with the OpenAPI document, and expired tokens are refused."""
    b = synth._Builder(NAT, synth.library_headers(synth.HTTPX_UA), seed=1)
    b.req("/openapi.json")
    b.req("/robots.txt")
    b.req("/api/v1/items/1", status=401)
    obs = [o for e in b.events if (o := observe_http(e))]
    assert not cr.is_hostile(obs, SessionExtras(), {"spec_fetches": 3, "adaptive_mutations": 1})
    assert cr.is_suspicious(obs[0])  # but no session of its own for whoever reads the description of the API


# --------------------------------------------------------------------------------------------------------------- bounds


def test_a_new_credential_with_every_request_stays_one_session() -> None:
    tr = SessionTracker()
    tr.observe_batch(labelled(script(1000, every=0.5), lambda i: i))
    assert len(tr) == 1
    s = shared_of(tr)
    assert len(s.credentials) == cr.MAX_CREDENTIALS and s.credentials_seen == 1000


def test_own_sessions_per_address_and_client_are_bounded() -> None:
    n = cr.MAX_OWN_SESSIONS + 20
    tr = SessionTracker()
    tr.observe_batch(labelled(script(n * 8, every=0.5), lambda i: i % n))
    assert len(shared_of(tr).own) == cr.MAX_OWN_SESSIONS and len(tr) == cr.MAX_OWN_SESSIONS + 1


def test_the_addresses_of_a_credential_are_bounded() -> None:
    tr = SessionTracker()
    for i in range(MAX_ADDRESSES + 5):
        tr.observe_batch(labelled(script(2, ip=f"203.0.113.{i + 1}"), lambda _: "shared key"))
    assert max(s.features["credentials"]["max_addresses"] for s in tr.sessions()) == MAX_ADDRESSES


def test_judging_apart_leaves_out_what_is_too_small_and_what_is_judged_elsewhere() -> None:
    def obs(name: str, n: int) -> list:  # type: ignore[type-arg]
        out = [o for e in script(n) if (o := observe_http(e))]
        for o in out:
            o.credential = name
        return out

    uses = {n: cr.CredentialUse(accepted=9) for n in "abcd"}
    groups = cr.by_credential(obs("a", 6) + obs("b", 3) + obs("c", 9) + obs("d", 7), uses, own={"d"})
    assert groups is not None and [len(g) for g in groups] == [9, 6]
    # Only small groups: the largest one, which is too small for a verdict. Everything elsewhere: an empty one.
    assert [len(g) for g in cr.by_credential(obs("a", 2) + obs("b", 3), uses, own=()) or []] == [3]
    assert cr.by_credential(obs("a", 6) + obs("b", 6), uses, own={"a", "b"}) == [[]]
    assert cr.by_credential(obs("a", 6), uses, own=()) is None  # one client
    many = {f"u{i}": cr.CredentialUse(accepted=9) for i in range(40)}
    crowd = [o for name in many for o in obs(name, 5)]
    assert len(cr.by_credential(crowd, many, own=()) or []) == cr.MAX_JUDGED


# ----------------------------------------------------------------------------------------------------- how sessions end


def test_an_idle_credential_ends_alone_and_starts_afresh() -> None:
    a = labelled(script(8), lambda i: "a")
    others = labelled(script(300, start=5), lambda i: "b")  # 100 minutes
    back = labelled(script(3, start=4000), lambda i: "a")
    tr = SessionTracker(idle_timeout_s=1800)
    tr.observe_batch(sorted(a + others[:100], key=lambda e: e.timestamp))
    first = own_of(tr, "a")
    assert first is not None
    tr.observe_batch(others[100:180])
    tr.expire_idle()
    assert own_of(tr, "a") is None and own_of(tr, "b") is not None
    tr.observe_batch(back)
    second = own_of(tr, "a")
    assert second is not None and second.id != first.id
    assert second.features["n_requests"] == 3  # not the requests of an hour ago
    assert len({s.id for s in tr.drain_dirty()} & {first.id, second.id}) == 2


def test_a_credential_coming_back_before_the_clean_up_ran_starts_afresh_too() -> None:
    """``expire_idle`` runs now and then; a request may come first."""
    a = labelled(script(8), lambda i: "a")
    others = labelled(script(180, start=5), lambda i: "b")  # an hour
    back = labelled(script(1, start=2100), lambda i: "a")
    tr = SessionTracker(idle_timeout_s=1800)
    tr.observe_batch(sorted(a + others[:100], key=lambda e: e.timestamp))
    first = own_of(tr, "a")
    assert first is not None
    tr.observe_batch(sorted(others[100:] + back, key=lambda e: e.timestamp))
    second = own_of(tr, "a")
    assert second is not None and second.id != first.id and second.features["n_requests"] == 1
    assert shared_of(tr).own.keys() == {ref("a"), ref("b")}


def test_the_shared_session_lives_as_long_as_its_own_sessions() -> None:
    """Every request counts for somebody else, but the shared session has seen it: ending it would forget an attacker."""
    a, b = labelled(script(200), lambda i: "a"), labelled(script(200, start=5), lambda i: "b")  # 66 minutes
    tr = SessionTracker(idle_timeout_s=1800)
    for e in sorted(a + b, key=lambda e: e.timestamp):
        tr.observe_batch([e])
        tr.expire_idle()
    shared = shared_of(tr)
    assert shared.id == a[0].session_id and tr.stats["expired"] == 0
    assert shared.last_active == b[-1].timestamp and shared.last_seen < a[10].timestamp
    end = script(1, start=10_000, ip="203.0.113.99")
    tr.observe_batch(end)
    tr.expire_idle()
    assert [s.source_ip for s in tr.sessions()] == ["203.0.113.99"]
    assert len(tr.drain_dirty()) == 4  # the three of the address, once each, and the new one


def test_eviction_takes_the_own_sessions_along() -> None:
    a, b = labelled(script(8), lambda i: "a"), labelled(script(8, start=5), lambda i: "b")
    tr = SessionTracker(max_sessions=3)
    tr.observe_batch(a + b)
    assert len(tr) == 3
    shared = shared_of(tr)
    tr._finalize(shared)
    assert len(tr) == 0 and shared.own == {} and tr._by_ip == {} and tr._by_id == {}
    rows = tr.drain_dirty()
    assert len(rows) == 3 and sum(r.request_count for r in rows) == 16


# ------------------------------------------------------------------------------------------- detectors keep one actor


async def _alerts(det, events: list[Event], tr: SessionTracker, ctx: DetectionContext) -> list:  # type: ignore[no-untyped-def,type-arg]
    set_current_tracker(tr)
    out = []
    for e in events:
        tr.observe_batch([e])
        out += await det.process(e, ctx)
    return out


async def test_the_verdict_on_the_shared_session_is_raised_by_whichever_request_completes_it(
    settings: Settings,
) -> None:
    """The agent attacks early with one credential and goes on with two that look fine: the alert must still come."""
    agent = synth.ai_agent(seed=1)
    tr = SessionTracker()
    tr.observe_batch(labelled(agent[:14], lambda i: "x"))
    shared = shared_of(tr)
    fine = script(
        24, start=(agent[14].timestamp - synth.T0).total_seconds(), every=1.0, ip=agent[0].source_ip or ""
    )
    tr.observe_batch(labelled(fine[:12], lambda i: i % 2))
    assert own_of(tr, 0) is not None and shared.judged_whole
    shared.ai_score = 0.75  # what matters here is who raises it, not how it got there
    set_current_tracker(tr)
    (event,) = labelled(fine[12:13], lambda i: 0)
    tr.observe_batch([event])
    assert event.session_id == own_of(tr, 0).id != shared.id  # type: ignore[union-attr]
    (alert,) = await AIAgentSessionDetector().process(event, DetectionContext(settings=settings))
    assert alert.details["session_id"] == shared.id and alert.entities["session_id"] == shared.id
    assert event.id not in alert.evidence_event_ids  # it may be somebody else's


async def test_detector_state_is_not_split_over_credentials(settings: Settings) -> None:
    """Description read with one credential, routes tried with others: the same alerts as without references."""
    b = synth._Builder(NAT, synth.library_headers(synth.HTTPX_UA), seed=1)
    for i in range(12):
        b.req(f"/api/v1/items/{i}")
        b.wait(1, 2)
    b.req("/openapi.json")
    for name in ("orders", "users", "invoices", "carts", "teams", "keys", "files", "hooks", "tags", "notes"):
        b.wait(1, 2)
        b.req(f"/api/v1/{name}")
    counts = []
    for pick in (lambda i: None, lambda i: i % 2, lambda i: i % 3):
        tr = SessionTracker()
        events = labelled(b.events, pick)
        alerts = await _alerts(SemanticReconDetector(), events, tr, DetectionContext(settings=settings))
        counts.append([(a.title, len(a.evidence_event_ids)) for a in alerts])
        keys = {event_actor_key(e) for e in events}
        assert keys == {shared_of(tr).id}
    assert counts[0] and counts[0] == counts[1] == counts[2]
    assert len({e.session_id for e in events}) > 1  # the sessions themselves were apart


@pytest.mark.parametrize("campaigns", [True, False])
async def test_a_bola_check_with_two_accounts_is_one_enumeration(settings: Settings, campaigns: bool) -> None:
    """Checking object-level authorization takes two accounts; each one alone would stay under the threshold."""
    settings.detection.campaigns_enabled = campaigns
    b = synth._Builder(NAT, synth.library_headers(synth.HTTPX_UA), seed=1)
    for i in range(20):
        b.req(
            f"/api/v1/orders/{1000 + i}",
            status=403 if i % 3 == 0 else 200,
            extra_headers={"cookie": "[REDACTED:cookie]"},
        )
        b.wait(1, 2)
    results = []
    for pick in (lambda i: None, lambda i: i % 2):
        events = labelled(b.events, pick)
        tr = SessionTracker()
        ctx = DetectionContext(settings=settings)
        set_current_tracker(tr)
        out = []
        for e in events:
            tr.observe_batch([e])
            await CampaignEnricher().enrich([e])
            out += await BolaDetector().process(e, ctx)
        results.append(
            [(a.severity, a.details["distinct_ids"], a.details["denied"], a.fingerprint) for a in out]
        )
    assert results[0] and results[0] == results[1]
    assert len({e.session_id for e in events}) == 3


def test_state_key_of_an_ended_own_session() -> None:
    """Detectors run after the whole batch: the session of an early event may have ended in the same batch."""
    a, b = labelled(script(8), lambda i: "a"), labelled(script(8, start=5), lambda i: "b")
    attack = labelled(script(1, start=165, path="/api/v1/items/1' OR '1'='1"), lambda i: "a")
    tr = SessionTracker()
    tr.observe_batch(a + b + attack)
    set_current_tracker(tr)
    assert tr.get(a[-1].session_id) is None
    assert {event_actor_key(e) for e in a + b + attack} == {shared_of(tr).id}
    assert tr.actor_id("unknown") == "unknown"


# ------------------------------------------------------------------------------------------------- ingest to sessions API


async def test_ingest_keeps_apart_what_a_gate_labels(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], admin_headers: dict[str, str]
) -> None:
    from tokiwa.cli import _create_token

    a, b = labelled(script(10), lambda i: "a"), labelled(script(10, start=5), lambda i: "b")
    payload = {"events": [e.model_dump(mode="json") for e in sorted(a + b, key=lambda e: e.timestamp)]}
    r = await client.post("/api/v1/ingest/events", json=payload, headers=ingest_headers)
    assert r.status_code == 200, r.text
    page = (await client.get("/api/v1/sessions", headers=admin_headers)).json()
    assert page["total"] == 3 and sum(s["request_count"] for s in page["items"]) == 20
    counts = [s["features"]["credentials"] for s in page["items"]]
    (shared,) = [s["id"] for s, c in zip(page["items"], counts, strict=True) if "own_sessions" in c]
    assert sorted(c.get("shared_session", "") for c in counts) == ["", shared, shared]
    assert not re.search(
        r"cookie:[0-9a-f]{16}", json.dumps(page)
    )  # counts for people, the reference stays in the event

    # The same labels from a token that is not a Gate's: anybody could make them up.
    sensor = {"X-Tokiwa-Token": await _create_token("log-agent", ["ingest"])}
    fake = labelled(script(10, ip="198.51.100.41"), lambda i: i % 2)
    payload = {"events": [e.model_dump(mode="json") for e in fake]}
    assert (await client.post("/api/v1/ingest/events", json=payload, headers=sensor)).status_code == 200
    page = (
        await client.get("/api/v1/sessions", params={"source_ip": "198.51.100.41"}, headers=admin_headers)
    ).json()
    assert page["total"] == 1 and "credentials" not in page["items"][0]["features"]
