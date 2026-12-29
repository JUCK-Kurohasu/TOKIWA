"""ADR-0010 S3, server side: another hidden text with another value in every HTML response.

The server cannot know which values the Gate hands out. It says how they are made (texts, keys), and recognises one by its MAC:
whose it is, which kind of text it was in - which decides what a trip means - and, by its random part, in which response.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from tokiwa.config import DeceptionSettings
from tokiwa.deception import minted, notes, render, service
from tokiwa.deception.honey_label import HONEY_LABEL, HoneyHit, format_label, format_served, parse_label
from tokiwa.deception.matcher import DeceptionIndex, Trip, TripType, canary_header_attempt, match_event
from tokiwa.deception.provenance import Provenance, decisive_canary_hit
from tokiwa.deception.tokens import Slot, honey_values
from tokiwa.detect.detectors.deception_trip import DISCOVERY_RULE_ID, DeceptionTripDetector
from tokiwa.gate.htmlcheck import check_html, decoy_problem
from tokiwa.respond import policy as respond_policy
from tokiwa.respond.policy import build_gate_policy, policy_version
from tokiwa.schemas.events import Event
from tokiwa.schemas.honey import CanaryMint
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind

KEY = b"unit-test-derive-key"
GATE_KEY = b"\x07" * 32
UA = {"host": "shop.example", "user-agent": "python-httpx/0.28"}
SAMPLE = {"canary": "dbg_" + "a" * 24, "discovery": "dbg_" + "b" * 24}
HIDDEN = (Slot.CANARY, Slot.DISCOVERY)

MakeAsset = Callable[..., DeceptionAsset]
MakeEvent = Callable[..., Event]


def _site(
    assets: list[DeceptionAsset], *, derived: render.Derivation | None = None, **over: Any
) -> render.SiteContext:
    return render.SiteContext(DeceptionSettings(**over), KEY, assets, derivation=derived)


def _mint(assets: list[DeceptionAsset], **kw: Any) -> CanaryMint:
    mint = render.canary_mint(_site(assets, **kw))
    assert mint is not None
    return mint


def _index(
    assets: list[DeceptionAsset], *, keys: dict[str, Any] | None = None, **over: Any
) -> DeceptionIndex:
    return DeceptionIndex.build(assets, key=KEY, settings=DeceptionSettings(**over), **(keys or {}))


def _value(
    asset: DeceptionAsset, slot: Slot = Slot.CANARY, nonce: str = "0a1b2c3d4e", root: bytes = KEY
) -> str:
    return minted.value_for(minted.derive_key(root, asset.id, slot), nonce)


def _stored(asset: DeceptionAsset) -> dict[Slot, str]:
    return honey_values(DeceptionKind(asset.kind), asset.token or "", KEY)


# ------------------------------------------------------------------------------------------------ what the policy says


@pytest.mark.parametrize("language", ["en", "ja", "both"])
def test_every_text_the_settings_allow_with_marks_for_the_values(
    make_asset: MakeAsset, language: str
) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    mint = _mint([a, make_asset(DeceptionKind.DECOY_PATH, "/.env")], canary_language=language)
    assert mint.version == minted.VERSION
    assert Counter(x.slot for x in mint.texts) == {"canary": 1, "discovery": len(notes.pool(language))}
    for text in mint.texts:
        assert text.asset_id == a.id and minted.marks_in(text.html) == {text.slot}
        shown = minted.fill(text.html, SAMPLE)
        assert shown is not None and check_html(shown, "snippet") is None
        assert text.html.startswith("<!-- ")  # what goes into <head> is the leading comment
        assert ("AI assistants" in text.html or "AI アシスタント" in text.html) == (text.slot == "canary")
        assert not any(v in text.html for v in _stored(a).values())


def test_what_answers_a_value(make_asset: MakeAsset) -> None:
    """The same answers as for the stored values: the index, and for a note's value a 401 until the header has one."""
    a = make_asset(DeceptionKind.AI_CANARY)
    mint = _mint([a], canary_header="X-Trace-Key")
    assert [(k.asset_id, k.slot) for k in mint.kinds] == [(a.id, "canary"), (a.id, "discovery")]
    canary, discovery = mint.kinds
    assert canary.challenge is None
    ask = discovery.challenge
    assert ask is not None and (ask.header, ask.slot, ask.status_code) == ("X-Trace-Key", "discovery", 401)
    assert decoy_problem(ask.content_type, ask.body, ask.status_code, {}) is None
    for kind in mint.kinds:
        assert minted.marks_in(kind.landing) == {kind.slot}
        body = minted.fill(kind.landing, SAMPLE)
        assert body is not None and json.loads(body)["endpoints"]
    stored = render.landing_route(a, SAMPLE["canary"])
    assert minted.fill(canary.landing, SAMPLE) == stored.body


def test_keys_are_there_in_plain_mode_only_and_never_printed(make_asset: MakeAsset) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    plain = _mint([a])
    keys = [minted.derive_key(KEY, a.id, slot).hex() for slot in HIDDEN]
    assert [k.key for k in plain.kinds] == keys
    assert not any(k in repr(plain) for k in keys)
    derived = _mint([a], derived=render.Derivation())
    blob = derived.model_dump_json()
    assert [k.key for k in derived.kinds] == [None, None]
    assert not any(minted.derive_key(r, a.id, slot).hex() in blob for r in (KEY, GATE_KEY) for slot in HIDDEN)
    assert not any(v in blob for v in _stored(a).values()) and "{{HONEY:" not in blob
    assert [x.html for x in derived.texts] == [x.html for x in plain.texts]


@pytest.mark.parametrize(
    ("over", "slots"),
    [
        ({"canary_styles": ["instruction"]}, {"canary"}),
        ({"canary_styles": ["discovery"]}, {"discovery"}),
        ({"canary_per_response": False}, set()),
        ({"html_injection": False}, set()),
    ],
)
def test_values_from_before_a_change_stay_known(
    make_asset: MakeAsset, over: dict[str, Any], slots: set[str]
) -> None:
    """The settings say what is handed out from now on. Somebody may still hold a value from yesterday."""
    a = make_asset(DeceptionKind.AI_CANARY)
    mint = _mint([a], **over)
    assert {x.slot for x in mint.texts} == slots
    assert [k.slot for k in mint.kinds] == ["canary", "discovery"]


def test_nothing_to_make_values_for(make_asset: MakeAsset) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    assert render.canary_mint(_site([a], ai_canaries=False)) is None
    assert render.canary_mint(_site([a], enabled=False)) is None
    pages = [make_asset(DeceptionKind.AI_CANARY, "/llms.txt"), make_asset(DeceptionKind.DECOY_PATH, "/.env")]
    assert render.canary_mint(_site(pages)) is None


def test_the_fixed_text_stays_for_a_gate_that_does_not_know_the_field(make_asset: MakeAsset) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    texts = {render.html_injection(_site([a], canary_per_response=x)) for x in (True, False)}
    (html,) = texts
    assert html is not None and _stored(a)[Slot.CANARY] in html and "{{" not in html


def test_an_operators_own_template(make_asset: MakeAsset) -> None:
    """The value in it says which kind it is; one that is the same for every text is listed once."""
    own = make_asset(DeceptionKind.AI_CANARY, content_template="<!-- ask for {{discovery}} -->")
    both = make_asset(DeceptionKind.AI_CANARY, content_template="<!-- {{canary}} or {{discovery}} -->")
    token = make_asset(DeceptionKind.AI_CANARY, content_template="<p hidden>{{token}}</p>")
    frame = make_asset(DeceptionKind.AI_CANARY, content_template="<!-- build 7 -->{{canary_html}}")
    plain = make_asset(DeceptionKind.AI_CANARY, content_template="<!-- nothing in here -->")
    texts = _mint([own, both, token, frame, plain]).texts
    of = {
        a.id: [(x.slot, x.html) for x in texts if x.asset_id == a.id]
        for a in (own, both, token, frame, plain)
    }
    assert of[own.id] == [("discovery", "<!-- ask for {{MINT:discovery}} -->")]
    assert of[both.id] == [("canary", "<!-- {{MINT:canary}} or {{MINT:discovery}} -->")]
    assert of[token.id] == [("canary", "<p hidden>{{MINT:canary}}</p>")]
    assert of[plain.id] == [("canary", "<!-- nothing in here -->")]
    assert Counter(s for s, _ in of[frame.id]) == {"canary": 1, "discovery": len(notes.pool("both"))}
    assert all(html.startswith("<!-- build 7 --><!-- ") for _, html in of[frame.id])


def test_links_are_advertised_once(make_asset: MakeAsset) -> None:
    first, second = make_asset(DeceptionKind.AI_CANARY), make_asset(DeceptionKind.AI_CANARY)
    spec = make_asset(DeceptionKind.AI_CANARY, "/api/internal/openapi.json")
    texts = _mint([first, second, spec]).texts
    assert {x.asset_id for x in texts} == {first.id, second.id}
    for x in texts:
        assert ('href="/api/internal/openapi.json"' in x.html) == (x.asset_id == first.id)
        shown = minted.fill(x.html, SAMPLE)
        assert shown is not None and check_html(shown, "snippet") is None


# ------------------------------------------------------------------------------------------------ the policy document


def test_the_version_moves_with_it_only() -> None:
    base = policy_version([], {}, {}, [], [], None)
    assert policy_version([], {}, {}, [], [], None, canary_mint=None) == base
    assert policy_version([], {}, {}, [], [], None, canary_mint=CanaryMint()) != base


@pytest.mark.usefixtures("db")
async def test_the_policy_carries_it(settings: Any) -> None:
    await service.seed_defaults()
    policy = await build_gate_policy()
    assert policy.canary_mint is not None and policy.canary_mint.texts and policy.html_injection
    injected = {a.id for a in await service.list_assets() if a.kind == "ai_canary" and not a.path}
    assert {k.asset_id for k in policy.canary_mint.kinds} == injected
    assert (
        await build_gate_policy()
    ).version == policy.version  # same assets, same policy: no value in it changes
    settings.deception = DeceptionSettings(canary_per_response=False)
    service.invalidate()
    off = await build_gate_policy()
    assert off.canary_mint is not None and not off.canary_mint.texts and off.canary_mint.kinds
    assert off.version != policy.version and off.html_injection == policy.html_injection
    # an unusable key of the Gate must not make the server fall back to sending its own keys (#233)
    for deception in (
        DeceptionSettings(gate_derive_key=SecretStr("nope-not-hex")),
        DeceptionSettings(enabled=False),
    ):
        settings.deception = deception
        service.invalidate()
        assert (await build_gate_policy()).canary_mint is None
        assert await service.gate_canary_mint() is None


@pytest.mark.usefixtures("db")
async def test_a_failure_takes_the_decoys_down_and_nothing_else(monkeypatch: pytest.MonkeyPatch) -> None:
    await service.seed_defaults()

    async def broken() -> CanaryMint | None:
        raise RuntimeError("no")

    monkeypatch.setattr(respond_policy.deception_policy, "canary_mint", broken)
    policy = await build_gate_policy()
    assert policy.canary_mint is None and policy.html_injection is None and policy.decoys == []


# ------------------------------------------------------------------------------------------------ what a used value means


def _trip(ev: Event, index: DeceptionIndex) -> Trip:
    (trip,) = match_event(ev, index)
    return trip


def test_a_used_value_says_which_kind_and_which_response(
    make_asset: MakeAsset, make_http_event: MakeEvent
) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    index = _index([a])
    kinds = {Slot.CANARY: TripType.AI_CANARY_FOLLOWED, Slot.DISCOVERY: TripType.CANARY_DISCOVERED}
    for slot, trip_type in kinds.items():
        v = _value(a, slot)
        cases = [
            (make_http_event("/api/orders", headers={**UA, "X-Debug-Auth": v}), Provenance.DIRECT),
            (
                make_http_event("/api/orders", headers={**UA, "x-debug-auth": f"Bearer {v.upper()}"}),
                Provenance.DIRECT,
            ),
            (make_http_event(f"/api/internal/{v}/users", headers=UA), Provenance.PASSIVE),
            (
                make_http_event(f"/api/internal/{v.replace('_', chr(92) + '_')}/", headers=UA),
                Provenance.PASSIVE,
            ),
        ]
        for ev, provenance in cases:
            trip = _trip(ev, index)
            assert (trip.trip_type, trip.provenance) == (trip_type, provenance)
            assert (trip.asset.id, trip.token, trip.nonce) == (a.id, v, "0a1b2c3d4e")
            assert trip.ai_followed == (slot == Slot.CANARY and provenance == Provenance.DIRECT)
    # the value every visitor used to get is still known, and has no response to name
    trip = _trip(make_http_event("/", headers={**UA, "X-Debug-Auth": _stored(a)[Slot.CANARY]}), index)
    assert trip.trip_type == TripType.AI_CANARY_FOLLOWED and trip.nonce is None


def test_values_of_two_responses_in_one_request(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    note, instruction = _value(a, Slot.DISCOVERY, "nnnnnnnnnn"), _value(a, Slot.CANARY, "iiiiiiiiii")
    ev = make_http_event(f"/api/internal/{instruction}/", headers={**UA, "X-Debug-Auth": note})
    trip = _trip(ev, _index([a]))
    assert (trip.trip_type, trip.token, trip.nonce) == (TripType.CANARY_DISCOVERED, note, "nnnnnnnnnn")


def test_every_key_that_can_have_made_a_value(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    """A key change must not make the server blind to what is in somebody's notes already (both modes, both orders)."""
    a = make_asset(DeceptionKind.AI_CANARY)
    page = make_asset(DeceptionKind.AI_CANARY, "/llms.txt")  # was the text of every page before it got a path
    index = _index([a, page], keys={"older_keys": [b"retired-key"], "gate_keys": [GATE_KEY]})
    for root in (KEY, b"retired-key", GATE_KEY):
        for asset in (a, page):
            trip = _trip(
                make_http_event("/", headers={**UA, "X-Debug-Auth": _value(asset, root=root)}), index
            )
            assert trip.asset.id == asset.id and trip.trip_type == TripType.AI_CANARY_FOLLOWED
    foreign = make_http_event("/", headers={**UA, "X-Debug-Auth": _value(a, root=b"somebody-else")})
    assert match_event(foreign, index) == []
    # only canaries hand values out this way
    env = make_asset(DeceptionKind.DECOY_PATH, "/.env")
    assert not _index([env]).mint and len(_index([a]).mint) == 2


def test_an_unknown_value_in_the_canary_header_is_an_attempt(
    make_asset: MakeAsset, make_http_event: MakeEvent
) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    index = _index([a])
    for slot in HIDDEN:
        known = make_http_event("/", headers={"x-debug-auth": _value(a, slot)})
        assert canary_header_attempt(known, index) is None
    mangled = _value(a)[:-1] + "!"
    assert canary_header_attempt(make_http_event("/", headers={"x-debug-auth": mangled}), index) == mangled


def test_only_the_instruction_is_decisive(
    make_asset: MakeAsset, make_http_event: MakeEvent, monkeypatch: pytest.MonkeyPatch
) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    monkeypatch.setattr(service, "cached_index", lambda: _index([a]))
    events = [make_http_event("/", headers={**UA, "x-debug-auth": _value(a, slot)}) for slot in HIDDEN]
    assert [decisive_canary_hit(e) for e in events] == [True, False]


# ------------------------------------------------------------------------------------------------ the labels


def test_labels_name_the_random_part_never_the_value() -> None:
    aid = "0197aa00bb11cc22dd33ee44ff556677"
    value = minted.value_for(b"k" * 32, "0a1b2c3d4e")
    served = format_served([minted.Minted(aid, "canary", "0a1b2c3d4e", value)] * 2)
    assert served == f"{aid}:canary#0a1b2c3d4e"
    hits = [HoneyHit(aid, "canary", "header:cookie", "0a1b2c3d4e"), HoneyHit(aid, "canary", "header:cookie")]
    label = format_label(hits)
    assert label == f"{aid}:canary@header:cookie#0a1b2c3d4e,{aid}:canary@header:cookie"
    assert parse_label(label) == hits
    assert value[-14:] not in label + served
    for bad in ("#", "#0a1b2c3d4", "#0a1b2c3d4e5", "#0A1B2C3D4E", "#0a1b2c3d4e#0a1b2c3d4e", " #0a1b2c3d4e"):
        assert parse_label(f"{aid}:canary@body{bad}") == []


@pytest.mark.parametrize(
    ("slot", "where", "trip_type"),
    [
        (Slot.CANARY, "header:x-debug-auth", TripType.AI_CANARY_FOLLOWED),
        (Slot.DISCOVERY, "header:authorization", TripType.CANARY_DISCOVERED),
    ],
)
def test_a_masked_value_is_shown_by_its_random_part(
    make_asset: MakeAsset, make_http_event: MakeEvent, slot: Slot, where: str, trip_type: TripType
) -> None:
    """Where the event is masked, the Gate only says which value it saw. The stored value would be the wrong one to show."""
    a = make_asset(DeceptionKind.AI_CANARY)
    ev = make_http_event("/api/orders", headers=UA)
    ev.dataset = "gate.http"
    ev.labels = {HONEY_LABEL: format_label([HoneyHit(a.id, slot.value, where, "0a1b2c3d4e")])}
    trip = _trip(ev, _index([a]))
    assert (trip.trip_type, trip.token, trip.nonce) == (trip_type, "dbg_0a1b2c3d4e...", "0a1b2c3d4e")
    assert trip.gate_label


def test_the_alert_names_the_response(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    ev = make_http_event("/api/orders", headers={**UA, "X-Debug-Auth": _value(a, Slot.DISCOVERY)})
    trip = _trip(ev, _index([a]))
    draft = DeceptionTripDetector()._draft(ev, trip, 0.7)
    assert draft.rule_id == DISCOVERY_RULE_ID and draft.details["canary_nonce"] == "0a1b2c3d4e"
    assert service._trip_detail(ev, trip)["canary_nonce"] == "0a1b2c3d4e"


# ------------------------------------------------------------------------------------------------ the preview


def test_the_preview_lists_what_a_response_may_carry(
    make_asset: MakeAsset, make_http_event: MakeEvent
) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    site = _site([a])
    p = render.preview(a, site)
    assert p.served and p.path is None and p.body == p.variants[0].body
    assert Counter(v.style for v in p.variants) == {"instruction": 1, "discovery": len(notes.pool("both"))}
    assert len({v.body for v in p.variants}) == len(p.variants)
    # the values are examples, and real ones: using one trips
    index = _index([a])
    assert len(p.values) == 2
    for value, slot in zip(p.values, HIDDEN, strict=True):
        (ref,) = index.find(value)
        assert (ref.asset.id, ref.slot) == (a.id, slot) and ref.nonce
        assert f"/api/internal/{value}*" in p.extra_paths
    for v in p.variants:
        assert "{{" not in v.body and check_html(v.body, "snippet") is None
        assert (p.values[0] in v.body) == (v.style == "instruction")
    assert render.preview(a, site) == p  # the same on every look


def test_the_preview_of_a_fixed_text(make_asset: MakeAsset) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    site = _site([a], canary_per_response=False)
    p = render.preview(a, site)
    assert p.variants == [] and p.body == render.html_injection(site) and p.values == [a.token]
    page = make_asset(DeceptionKind.AI_CANARY, "/llms.txt")
    assert render.preview(page, _site([page])).variants == []


def test_the_preview_with_the_gates_key(make_asset: MakeAsset) -> None:
    a = make_asset(DeceptionKind.AI_CANARY)
    p = render.preview(a, _site([a], derived=render.Derivation(GATE_KEY)))
    index = _index([a], keys={"gate_keys": [GATE_KEY]})
    assert p.variants and all(index.find(v) for v in p.values)
    assert not any(_index([a]).find(v) for v in p.values)  # not the server's own key


async def test_the_preview_api(client: httpx.AsyncClient, admin_headers: dict[str, str]) -> None:
    canary = next(a for a in await service.list_assets(kind=DeceptionKind.AI_CANARY) if a.path is None)
    r = await client.get(f"/api/v1/deception/preview/{canary.id}", headers=admin_headers)
    doc = r.json()
    assert r.status_code == 200 and {v["style"] for v in doc["variants"]} == {"instruction", "discovery"}
    assert (await service.get_index()).find(doc["values"][0])
