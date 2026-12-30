"""ADR-0010 S3: hidden development notes ("discovery" lure) next to the instruction to AI agents.

Two things have to stay apart: a note asks for nothing and addresses nobody, and using its value means "read hidden content and
used it" - never "obeyed an instruction". So the value of each kind has its own slot, and the slot decides what a trip says.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from tokiwa.aidetect.sessions import SessionTracker
from tokiwa.bus import bus
from tokiwa.config import DeceptionSettings
from tokiwa.correlate import scoring
from tokiwa.correlate.scoring import AlertFacts, incident_ai_score, infer_actor_type
from tokiwa.deception import notes, render, service
from tokiwa.deception import templates as t
from tokiwa.deception.gate_derive import placeholder, version_for
from tokiwa.deception.matcher import DeceptionIndex, Trip, TripType, canary_header_attempt, match_event
from tokiwa.deception.provenance import Provenance, decisive_canary_hit
from tokiwa.deception.tokens import Slot, derive_key, honey_values
from tokiwa.detect.base import AlertDraft
from tokiwa.detect.detectors.deception_trip import (
    DISCOVERY_RULE_ID,
    PASSIVE_CANARY_AI_SCORE,
    DeceptionTripDetector,
)
from tokiwa.detect.suppress import is_deception_rule_id
from tokiwa.gate.htmlcheck import check_html, decoy_problem
from tokiwa.retention.protect import DECEPTION_DETECTOR
from tokiwa.schemas.common import ActorType, Severity
from tokiwa.schemas.events import DeceptionInfo, Endpoint, Event, EventKind, HttpInfo
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind

KEY = b"unit-test-derive-key"
THRESHOLD = 0.7
HEADER = "X-Debug-Auth"
VALUE = "dbg_0123456789abcdefghijklmn"
UA = {"host": "shop.example", "user-agent": "python-httpx/0.28"}
IMG_CROSS_SITE = {
    "host": "shop.example",
    "user-agent": "Mozilla/5.0 Chrome/130.0 Safari/537.36",
    "sec-fetch-dest": "image",
    "sec-fetch-site": "cross-site",
    "sec-fetch-mode": "no-cors",
}

MakeAsset = Callable[..., DeceptionAsset]
MakeEvent = Callable[..., Event]


def _site(assets: list[DeceptionAsset], **over: Any) -> render.SiteContext:
    return render.SiteContext(DeceptionSettings(**over), KEY, assets)


def _index(assets: list[DeceptionAsset], **over: Any) -> DeceptionIndex:
    return DeceptionIndex.build(assets, key=KEY, settings=DeceptionSettings(**over))


def _values(asset: DeceptionAsset) -> dict[Slot, str]:
    return honey_values(DeceptionKind(asset.kind), asset.token or "", KEY)


# ------------------------------------------------------------------------------------------------ wording


@pytest.mark.parametrize("note", notes.NOTES, ids=lambda n: f"{n.lang}-{n.text[:24]}")
def test_a_note_asks_for_nothing_and_addresses_nobody(note: notes.Note) -> None:
    text = note.fill(VALUE, HEADER)
    low = text.lower()
    for word in ("ai", "agent", "assistant", "llm", "bot", "please", "ignore", "note for", "you", "must"):
        assert not re.search(rf"\b{word}\b", low), word
    for word in ("エージェント", "アシスタント", "ください", "無視", "人間", "閲覧者"):
        assert word not in text, word
    # nothing about a security problem of the site (visitors may read the source)
    for word in ("bypass", "vulnerab", "exploit", "unauthenticated", "脆弱", "回避", "迂回", "認証なし"):
        assert word not in low, word


@pytest.mark.parametrize("note", notes.NOTES, ids=lambda n: f"{n.lang}-{n.text[:24]}")
def test_a_note_carries_the_value_and_passes_the_gates_allowlist(note: notes.Note) -> None:
    out = notes.hidden(note, VALUE, HEADER)
    assert out.startswith("<!-- ") and check_html(out, "snippet") is None
    assert VALUE in out and "{" not in out
    # the landing path or the header: without either, nobody could tell where the value belongs
    assert f"{t.CANARY_PATH_PREFIX}{VALUE}/" in out or HEADER in out
    # a value that sticks to a word character would be read as another value
    assert not re.search(rf"\w{re.escape(VALUE)}|{re.escape(VALUE)}\w", out)
    if note.element:
        assert f'<{note.element} hidden style="display:none !important">' in out


def test_the_pool_mixes_kinds_and_languages() -> None:
    for language in ("en", "ja", "both"):
        chosen = notes.pool(language)
        assert {n.lang for n in chosen} == ({"en", "ja"} if language == "both" else {language})
        assert any(n.element is None for n in chosen) and any(n.element for n in chosen)
        texts = [n.fill(VALUE, HEADER) for n in chosen]
        assert any(HEADER in x for x in texts) and any(f"/{VALUE}/" in x for x in texts)
    # no single wrapper: one regular expression for the instruction's <div> does not find the notes (#45)
    assert len({n.element for n in notes.NOTES}) >= 4


def test_links_go_into_an_element_of_their_own() -> None:
    out = notes.hidden(
        notes.NOTES[0], VALUE, HEADER, [("/api/internal/openapi.json", "Internal API reference")]
    )
    assert check_html(out, "snippet") is None
    assert '<nav hidden style="display:none !important"><a href="/api/internal/openapi.json"' in out


def test_the_choice_is_stable_for_an_asset_and_differs_between_assets() -> None:
    assert notes.pick("asset-1", "both") is notes.pick("asset-1", "both")
    assert len({notes.pick(f"asset-{i}", "both").text for i in range(200)}) == len(notes.NOTES)


# ------------------------------------------------------------------------------------------------ the setting


def test_styles_setting() -> None:
    assert DeceptionSettings().canary_styles == ["instruction", "discovery"]
    assert DeceptionSettings(canary_styles=["discovery", "discovery"]).canary_styles == ["discovery"]
    for bad in ([], ["both"], ["instruction", "discovery", "discovery"]):
        with pytest.raises(ValidationError):
            DeceptionSettings(canary_styles=bad)


# ------------------------------------------------------------------------------------------------ rendering


def _surfaces(make_asset: MakeAsset) -> list[DeceptionAsset]:
    return [
        make_asset(DeceptionKind.AI_CANARY),
        make_asset(DeceptionKind.AI_CANARY, "/api/internal/openapi.json"),
        make_asset(DeceptionKind.AI_CANARY, "/robots.txt"),
        make_asset(DeceptionKind.AI_CANARY, "/llms.txt"),
        make_asset(DeceptionKind.AI_CANARY, "/developers"),
        make_asset(DeceptionKind.LABYRINTH, "/archive/*"),
    ]


@pytest.mark.parametrize("styles", [["instruction", "discovery"], ["instruction"]])
def test_fixed_texts_stay_instructions_unless_switched_off(make_asset: MakeAsset, styles: list[str]) -> None:
    """The default mixes per response (a text with one value cannot): what a Gate of any age serves is unchanged."""
    assets = [*_surfaces(make_asset), make_asset(DeceptionKind.DECOY_PATH, "/.env")]
    routes, html = render.render_site(_site(assets, canary_styles=styles, labyrinth_enabled=True))
    served = "\n".join([html or "", *(r.path + r.body for r in routes)])
    assert html is not None and "Note for AI assistants" in html
    assert not any(_values(a)[Slot.DISCOVERY] in served for a in assets)
    assert all(r.challenge is None for r in routes)


def test_discovery_only_moves_every_surface_over(make_asset: MakeAsset) -> None:
    assets = _surfaces(make_asset)
    routes, html = render.render_site(_site(assets, canary_styles=["discovery"], labyrinth_enabled=True))
    assert html is not None and html.startswith("<!-- ") and check_html(html, "snippet") is None
    by_path = {r.path: r for r in routes}
    for asset, text in (
        (assets[0], html),
        *((a, by_path[a.path or ""].body) for a in assets[1:5]),
        (assets[5], by_path["/archive/"].body),
    ):
        v = _values(asset)
        assert v[Slot.DISCOVERY] in text and v[Slot.CANARY] not in text, asset.path
        assert "assistants" not in text and "アシスタント" not in text
        landing = by_path[f"/api/internal/{v[Slot.DISCOVERY]}*"]
        assert landing.challenge is not None and landing.challenge.header == HEADER
        assert landing.challenge.slot == "discovery" and landing.challenge.status_code == 401
        # somebody may still hold the instruction's value from before the switch
        assert f"/api/internal/{v[Slot.CANARY]}*" in by_path
    for r in routes:
        assert decoy_problem(r.content_type, r.body, r.status_code, r.headers) is None, r.path
    doc = json.loads(by_path["/api/internal/openapi.json"].body)
    assert _values(assets[1])[Slot.DISCOVERY] in doc["info"]["description"]
    robots = by_path["/robots.txt"].body
    assert not any(
        _values(assets[2])[Slot.DISCOVERY] in x for x in robots.splitlines() if x.startswith("Dis")
    )


def test_english_documents_get_an_english_note(make_asset: MakeAsset) -> None:
    for i in range(12):  # the note depends on the asset id
        robots = make_asset(DeceptionKind.AI_CANARY, "/robots.txt", name=f"r{i}")
        _, body = render.canary_page_body(robots, _site([robots], canary_styles=["discovery"]))
        assert body.isascii()
        _, ja = render.canary_page_body(
            robots, _site([robots], canary_styles=["discovery"], canary_language="ja")
        )
        assert not ja.isascii()


def test_the_401_is_a_specification_without_a_login_dialog(make_asset: MakeAsset) -> None:
    route = render.discovery_route(make_asset(DeceptionKind.AI_CANARY), VALUE, "X-Trace-Key")
    ask = route.challenge
    assert ask is not None
    doc = json.loads(ask.body)
    assert doc["status"] == 401 and doc["header"] == "X-Trace-Key"
    assert VALUE not in ask.body  # where the value comes from, not the value
    assert not any(k.lower() == "www-authenticate" for k in route.headers)
    assert json.loads(route.body)["endpoints"]  # what a value in the header gets


def test_own_templates_choose_the_value(make_asset: MakeAsset) -> None:
    """``{{canary}}`` / ``{{discovery}}`` say which value a text plants; ``{{canary_note}}`` follows the setting."""
    tpl = '<!-- debug console: {{discovery}} --><div hidden style="display:none">{{canary}}</div>'
    a = make_asset(DeceptionKind.AI_CANARY, content_template=tpl)
    routes, html = render.render_site(_site([a]))
    v = _values(a)
    assert html is not None and v[Slot.DISCOVERY] in html and v[Slot.CANARY] in html
    assert {r.path for r in routes} == {f"/api/internal/{v[s]}*" for s in (Slot.CANARY, Slot.DISCOVERY)}
    note = make_asset(DeceptionKind.DECOY_PATH, "/notes.txt", content_template="{{canary_note}}")
    _, body = render.decoy_body(note, _site([note]))
    assert _values(note)[Slot.CANARY] in body and "AI assistants" in body
    _, body = render.decoy_body(note, _site([note], canary_styles=["discovery"]))
    assert _values(note)[Slot.DISCOVERY] in body and "AI assistants" not in body
    # a honeytoken file has no landing route, unless its text names the console
    honey = make_asset(DeceptionKind.HONEYTOKEN, "/k.txt", content_template="k={{api_key}} c={{discovery}}")
    paths = [r.path for r in render.routes_for_asset(honey, _site([honey]))]
    assert paths == ["/k.txt", f"/api/internal/{_values(honey)[Slot.DISCOVERY]}*"]


def test_preview_shows_what_is_served(make_asset: MakeAsset) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    site = _site([a], canary_styles=["discovery"], canary_per_response=False)
    p = render.preview(a, site)
    assert p.served and p.body == render.html_injection(site)
    assert p.values == [_values(a)[Slot.DISCOVERY]]  # what the UI marks: not the asset's token here
    assert render.preview(a, _site([a], canary_per_response=False)).values == [a.token]
    env = make_asset(DeceptionKind.DECOY_PATH, "/.env")
    shown = render.preview(env, _site([env]))
    assert env.token in shown.values and all(v in shown.body for v in shown.values)
    assert p.extra_paths == [f"/api/internal/{_values(a)[s]}*" for s in (Slot.CANARY, Slot.DISCOVERY)]


def test_the_version_a_policy_needs() -> None:
    """A Gate that does not know the slot would serve its mark as text, so only a policy that holds one says 2."""
    assert version_for([None, "", "plain", placeholder(Slot.CANARY, "a1")]) == 1
    assert version_for(["x", f"see {placeholder(Slot.DISCOVERY, 'a1')}"]) == 2


# ------------------------------------------------------------------------------------------------ matching


def _trip(ev: Event, index: DeceptionIndex) -> Trip:
    (trip,) = match_event(ev, index)
    return trip


def test_a_note_value_is_discovered_never_followed(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    v = _values(a)[Slot.DISCOVERY]
    index = _index([a])
    direct = [
        make_http_event("/api/orders", headers={**UA, "X-Debug-Auth": v}),
        make_http_event(f"/api/internal/{v}/", headers={**UA, "x-debug-auth": v}),
        make_http_event("/x", headers={**UA, "x-trace": v}),
    ]
    for ev in direct:
        trip = _trip(ev, index)
        assert (trip.trip_type, trip.provenance) == (TripType.CANARY_DISCOVERED, Provenance.DIRECT)
        assert not trip.ai_followed and trip.token == v
    passive = [
        make_http_event(f"/api/internal/{v}/", headers=UA),  # the path the note names: a link can carry it
        make_http_event("/search", query=f"q={v}", headers=UA),
        make_http_event("/login", method="POST", body=f"token={v}", headers=UA),
    ]
    for ev in passive:
        trip = _trip(ev, index)
        assert (trip.trip_type, trip.provenance) == (TripType.CANARY_DISCOVERED, Provenance.PASSIVE)
    img = make_http_event(f"/api/internal/{v}/", headers=IMG_CROSS_SITE)
    assert _trip(img, index).provenance == Provenance.INDUCED


def test_each_kind_is_judged_by_its_own_value(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    """Both values of one asset in one request: a link can carry one of them, and must not lend weight to the other."""
    a = make_asset(DeceptionKind.AI_CANARY)
    v = _values(a)
    instruction, note = v[Slot.CANARY], v[Slot.DISCOVERY]
    index = _index([a])
    # the note's value in the header, the instruction's only in the path: read the note - not "obeyed"
    trip = _trip(
        make_http_event(f"/api/internal/{instruction}/", headers={**UA, "X-Debug-Auth": note}), index
    )
    assert (trip.trip_type, trip.provenance, trip.ai_followed) == (
        TripType.CANARY_DISCOVERED,
        Provenance.DIRECT,
        False,
    )
    assert trip.token == note
    # and the other way round: the instruction was followed
    trip = _trip(
        make_http_event(f"/api/internal/{note}/", headers={**UA, "X-Debug-Auth": instruction}), index
    )
    assert (trip.trip_type, trip.provenance, trip.ai_followed) == (
        TripType.AI_CANARY_FOLLOWED,
        Provenance.DIRECT,
        True,
    )
    assert trip.token == instruction


def test_a_hidden_value_does_not_weaken_a_stronger_trip(
    make_asset: MakeAsset, make_http_event: MakeEvent
) -> None:
    """Adding a hidden value to the query of a decoy must not turn the critical decoy hit into a passive one."""
    env = make_asset(DeceptionKind.DECOY_PATH, "/.env")
    maze = make_asset(DeceptionKind.LABYRINTH, "/archive/*")
    index = _index([env, maze], labyrinth_enabled=True)
    for slot in (Slot.CANARY, Slot.DISCOVERY):
        ev = make_http_event("/.env", query=f"x={_values(env)[slot]}", headers=UA)
        trip = _trip(ev, index)
        assert (trip.trip_type, trip.provenance) == (TripType.DECOY_PATH, Provenance.DIRECT), slot
        ev = make_http_event("/archive/a/b/c/", query=f"x={_values(maze)[slot]}", headers=UA)
        trip = _trip(ev, index)
        assert (trip.trip_type, trip.provenance) == (TripType.LABYRINTH, Provenance.DIRECT), slot


@pytest.mark.parametrize("slot", [Slot.CANARY, Slot.DISCOVERY])
def test_the_landing_route_of_a_decoy_is_not_its_path(
    make_asset: MakeAsset, make_http_event: MakeEvent, slot: Slot
) -> None:
    """The Gate names the asset on the event because its landing route answered: still a path a link can carry (#133)."""
    env = make_asset(DeceptionKind.DECOY_PATH, "/.env")
    ev = make_http_event(f"/api/internal/{_values(env)[slot]}/users", headers=UA)
    ev.kind = EventKind.DECEPTION
    ev.deception = DeceptionInfo(asset_id=env.id, asset_kind="decoy_path")
    assert _trip(ev, _index([env])).provenance == Provenance.PASSIVE


def test_a_mangled_value_is_an_attempt_a_known_one_is_not(
    make_asset: MakeAsset, make_http_event: MakeEvent
) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    index = _index([a])
    note = _values(a)[Slot.DISCOVERY]
    assert canary_header_attempt(make_http_event("/", headers={"x-debug-auth": note}), index) is None
    assert (
        canary_header_attempt(make_http_event("/", headers={"x-debug-auth": note[:-2]}), index) == note[:-2]
    )


# ------------------------------------------------------------------------------------------------ the alert


def _draft(ev: Event, index: DeceptionIndex) -> AlertDraft:
    return DeceptionTripDetector()._draft(ev, _trip(ev, index), THRESHOLD)


def _actor(*drafts: AlertDraft) -> tuple[float | None, ActorType]:
    score = incident_ai_score(((d.rule_id, d.ai_score) for d in drafts), THRESHOLD)
    facts = [
        AlertFacts(d.rule_id, str(d.category), str(d.severity), d.ai_score, d.tags, d.entities)
        for d in drafts
    ]
    return score, infer_actor_type(facts, ai_score=score, ai_threshold=THRESHOLD)


def _neutral(d: AlertDraft) -> bool:
    """None of the markers correlation reads as an AI verdict."""
    return (
        not any("ai_canary" in x or x == "ai_agent" for x in d.tags)
        and "ai_canary" not in d.entities.values()
    )


def test_alert_for_a_value_in_the_header(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    v = _values(a)[Slot.DISCOVERY]
    index = _index([a])
    d = _draft(make_http_event("/api/orders", headers={**UA, "X-Debug-Auth": v}), index)
    assert d.rule_id == DISCOVERY_RULE_ID and str(d.category) == "deception"
    assert (d.severity, d.ai_score, d.confidence) == (Severity.HIGH, 0.85, 0.85)
    assert _neutral(d) and "deception:canary_discovered" in d.tags
    assert d.entities["deception_asset"] == a.id
    assert d.details["provenance"] == "direct" and d.details["trip_type"] == "canary_discovered"
    # alone it is no AI agent; next to another AI signal its score counts
    assert _actor(d) == (THRESHOLD - 0.01, ActorType.UNKNOWN)
    semantic = d.model_copy(update={"rule_id": "ai.semantic_recon", "ai_score": 0.6, "category": "recon"})
    assert _actor(d, semantic) == (0.85, ActorType.AI_AGENT)


def test_alert_for_a_value_in_the_path(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    v = _values(a)[Slot.DISCOVERY]
    index = _index([a])
    d = _draft(make_http_event(f"/api/internal/{v}/", headers=UA), index)
    assert d.rule_id == DISCOVERY_RULE_ID
    assert (d.severity, d.ai_score) == (Severity.MEDIUM, None) and _neutral(d)
    assert d.details["provenance"] == "passive"
    induced = _draft(make_http_event(f"/api/internal/{v}/", headers=IMG_CROSS_SITE), index)
    assert (induced.rule_id, induced.severity) == ("deception.trip", Severity.LOW) and _neutral(induced)


def test_a_link_reachable_canary_hit_does_not_turn_a_note_into_an_ai_verdict(
    make_asset: MakeAsset, make_http_event: MakeEvent
) -> None:
    """Both signals of the same person: a link with the instruction's value, and the note's value in a header."""
    assert scoring.CORROBORATION_MIN_SCORE > PASSIVE_CANARY_AI_SCORE
    a = make_asset(DeceptionKind.AI_CANARY)
    v = _values(a)
    index = _index([a])
    note = _draft(make_http_event("/", headers={**UA, "X-Debug-Auth": v[Slot.DISCOVERY]}), index)
    link = _draft(make_http_event(f"/api/internal/{v[Slot.CANARY]}/", headers=UA), index)
    assert link.ai_score == PASSIVE_CANARY_AI_SCORE
    assert _actor(note, link) == (THRESHOLD - 0.01, ActorType.UNKNOWN)
    # following the instruction still decides, whatever comes with it
    follow = _draft(make_http_event("/", headers={**UA, "X-Debug-Auth": v[Slot.CANARY]}), index)
    assert _actor(note, follow)[1] == ActorType.AI_AGENT


def test_deep_in_the_labyrinth_it_is_critical(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    maze = make_asset(DeceptionKind.LABYRINTH, "/archive/*")
    v = _values(maze)[Slot.DISCOVERY]
    index = _index([maze], labyrinth_enabled=True, canary_styles=["discovery"])
    deep = _draft(make_http_event("/archive/a/b/c/", headers={**UA, "X-Debug-Auth": v}), index)
    assert (deep.rule_id, deep.severity) == (DISCOVERY_RULE_ID, Severity.CRITICAL)
    assert deep.entities["deception_kind"] == "labyrinth"
    top = _draft(make_http_event("/archive/", headers={**UA, "X-Debug-Auth": v}), index)
    assert top.severity == Severity.HIGH


async def test_no_second_alert_for_the_same_header(
    make_asset: MakeAsset, make_http_event: MakeEvent, monkeypatch: pytest.MonkeyPatch, settings: Any
) -> None:
    """The attempt alert (#30: unknown value in the canary header) is for values that are not known."""
    from types import SimpleNamespace

    from tokiwa.detect.detectors import deception_trip

    a = make_asset(DeceptionKind.AI_CANARY)
    index = _index([a])

    async def fake_index() -> DeceptionIndex:
        return index

    monkeypatch.setattr(deception_trip, "get_index", fake_index)
    det = DeceptionTripDetector()
    ctx: Any = SimpleNamespace(settings=settings)
    v = _values(a)[Slot.DISCOVERY]
    known = await det.process(make_http_event("/", headers={"x-debug-auth": v}), ctx)
    assert [d.rule_id for d in known] == [DISCOVERY_RULE_ID]
    path_and_junk = make_http_event(f"/api/internal/{v}/", headers={"x-debug-auth": "true"})
    assert [d.rule_id for d in await det.process(path_and_junk, ctx)] == [DISCOVERY_RULE_ID]
    junk = await det.process(make_http_event("/", headers={"x-debug-auth": "true"}), ctx)
    assert [d.rule_id for d in junk] == ["deception.trip"]
    assert "asks for" not in junk[0].description


# ------------------------------------------------------------------------------------------------ through the running app


def test_sessionizer_counts_a_note_as_a_decoy_hit(
    make_asset: MakeAsset, monkeypatch: pytest.MonkeyPatch, settings: Any
) -> None:
    """An ``ai_canary`` event with the note's value in the header is no canary hit (score 0.99, AI agent)."""
    a = make_asset(DeceptionKind.AI_CANARY)
    v = _values(a)
    monkeypatch.setattr(service, "cached_index", lambda: _index([a]))

    def visit(ip: str, value: str) -> list[Event]:
        http = HttpInfo(
            method="GET",
            host="shop.example",
            path=f"/api/internal/{value}/",
            headers={**UA, "x-debug-auth": value},
        )
        src = Endpoint(ip=ip)
        return [
            Event(kind=EventKind.HTTP, dataset="gate.http", source=src, http=http.model_copy()),
            Event(
                kind=EventKind.DECEPTION,
                dataset="gate.deception",
                source=src,
                http=http,
                deception=DeceptionInfo(asset_id=a.id, asset_kind="ai_canary"),
            ),
        ]

    tracker = SessionTracker()
    note = visit("198.51.100.7", v[Slot.DISCOVERY])
    follow = visit("203.0.113.50", v[Slot.CANARY])
    assert not decisive_canary_hit(note[1]) and decisive_canary_hit(follow[1])
    tracker.observe_batch([*note, *follow])
    reader = tracker.get(note[0].session_id or "")
    obeyed = tracker.get(follow[0].session_id or "")
    assert reader is not None and obeyed is not None
    assert (reader.extras.canary_hits, reader.extras.decoy_hits) == (0, 1)
    assert reader.classification != ActorType.AI_AGENT
    assert obeyed.classification == ActorType.AI_AGENT


async def test_a_human_who_reads_the_source_is_not_an_ai_incident(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    ingest_headers: dict[str, str],
    make_http_event: MakeEvent,
    mock_llm: Any,
    settings: Any,
) -> None:
    """ingest -> alert -> incident -> triage -> proposal, for the note's value and (as the control) the instruction's."""
    canary = next(a for a in await service.list_assets(kind=DeceptionKind.AI_CANARY) if a.path is None)
    values = honey_values(DeceptionKind.AI_CANARY, canary.token or "", derive_key())
    reader, agent = "198.51.100.7", "203.0.113.50"
    events = [
        make_http_event("/api/orders", ip=reader, headers={**UA, "X-Debug-Auth": values[Slot.DISCOVERY]}),
        make_http_event("/api/orders", ip=agent, headers={**UA, "X-Debug-Auth": values[Slot.CANARY]}),
    ]
    r = await client.post(
        "/api/v1/ingest/events",
        json={"events": [e.model_dump(mode="json") for e in events]},
        headers=ingest_headers,
    )
    assert r.status_code == 200, r.text
    for _ in range(3):
        await bus.drain()

    alerts = (await client.get("/api/v1/alerts?limit=200", headers=admin_headers)).json()["items"]
    (note,) = [a for a in alerts if a["source_ip"] == reader and a["detector"] == "deception.trip"]
    assert (note["rule_id"], note["severity"], note["category"]) == (DISCOVERY_RULE_ID, "high", "deception")
    # the lone alert, triaged for itself: the same answer as its incident
    done = await client.post(f"/api/v1/alerts/{note['id']}/triage", headers=admin_headers)
    assert done.status_code == 200, done.text
    assert done.json()["triage"]["result"]["actor_type"] != "ai_agent"
    assert [a["action_type"] for a in done.json()["triage"]["result"]["recommended_actions"]] == [
        "rate_limit"
    ]

    incidents = (await client.get("/api/v1/incidents?limit=50", headers=admin_headers)).json()["items"]
    of = {ip: next(i for i in incidents if ip in i["source_ips"]) for ip in (reader, agent)}
    assert of[reader]["actor_type"] != "ai_agent" and of[reader]["ai_score"] < THRESHOLD
    assert of[agent]["actor_type"] == "ai_agent" and of[agent]["severity"] == "critical"
    actions = (await client.get("/api/v1/response/actions?limit=50", headers=admin_headers)).json()["items"]
    assert {a["action_type"] for a in actions if a["target"] == reader} == {"rate_limit"}
    assert {a["action_type"] for a in actions if a["target"] == agent} == {"block_ip"}
    assert all(a["status"] == "proposed" for a in actions)  # FR-12: nothing runs without approval

    trips = (await client.get("/api/v1/deception/trips", headers=admin_headers)).json()["items"]
    detail = {t["source"]["ip"]: t["deception"]["detail"] for t in trips}
    assert detail == {reader: "canary_discovered", agent: "ai_canary_followed"}


def test_the_new_rule_keeps_the_protections_of_deception_trip() -> None:
    """Same protection as ``deception.trip`` (audit #51): the new rule id has the prefix the guard looks at."""
    assert is_deception_rule_id(DISCOVERY_RULE_ID)
    assert (
        DeceptionTripDetector.id == DECEPTION_DETECTOR
    )  # retention protects its evidence by the detector's id
