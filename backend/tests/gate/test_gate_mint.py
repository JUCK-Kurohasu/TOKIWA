"""ADR-0010 S3, Gate side: every HTML response gets another hidden text with another value.

Pinned here: values and kinds change from response to response; the event of a response names the random part of its value and
never the value; a value that comes back is recognised without a list (its path is answered, the label names it); and whatever
does not fit - an old server, an unknown version, a refused text, a missing key - falls back to the fixed text or to nothing.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

import httpx
import pytest
from gate_helpers import FakeServer, GateFactory, Upstream, client_for, events_of
from pydantic import SecretStr
from starlette.applications import Starlette

from tokiwa.config import DeceptionSettings, Settings
from tokiwa.deception import minted, render, service
from tokiwa.deception.gate_derive import fingerprint, parse_key
from tokiwa.deception.honey_label import HONEY_LABEL, SERVED_LABEL
from tokiwa.deception.matcher import DeceptionIndex, TripType, match_event
from tokiwa.deception.provenance import Provenance
from tokiwa.deception.tokens import Slot
from tokiwa.gate import honeyscan
from tokiwa.gate.app import GateOptions
from tokiwa.gate.honey import HoneyKey, materialize
from tokiwa.gate.mint import CanaryMinter, sanitize_mint
from tokiwa.gate.policy import CompiledPolicy, DecoyMatcher, sanitize_policy
from tokiwa.respond.policy import build_gate_policy
from tokiwa.schemas.events import Endpoint, Event, EventKind, HttpInfo
from tokiwa.schemas.honey import CanaryMint, DecoyChallenge, HoneyDerivation, MintKind, MintText
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind, DecoyRoute, GatePolicy
from tokiwa.util import utcnow

KEY = "ab" * 32
ROOT = b"server-derive-key"
ASSET = "0197aa00bb11cc22dd33ee44ff556677"
OTHER = "0197aa00bb11cc22dd33ee44ff556688"
FIXED = '<div hidden style="display:none">fixed text dbg_AbCdEfGhIjKlMnOpQrStUvWx</div>'
VALUE = re.compile(r"dbg_[0-9a-z]{24}")
ASK = DecoyChallenge(header="X-Debug-Auth", slot="discovery", body='{"error": "missing_header"}')
C, D = Slot.CANARY, Slot.DISCOVERY
MC, MD = minted.mark(C), minted.mark(D)


def _key(slot: Slot, asset: str = ASSET, root: bytes = ROOT) -> bytes:
    return minted.derive_key(root, asset, slot)


def _value(slot: Slot = C, asset: str = ASSET, nonce: str = "0a1b2c3d4e", root: bytes = ROOT) -> str:
    return minted.value_for(_key(slot, asset, root), nonce)


def _kinds(asset: str = ASSET, *, keys: bool = True) -> list[MintKind]:
    return [
        MintKind(
            asset_id=asset,
            slot=s.value,
            key=_key(s, asset).hex() if keys else None,
            landing=json.dumps({"kind": s.value, "self": f"/api/internal/{minted.mark(s)}"}),
            challenge=ASK if s == D else None,
        )
        for s in (C, D)
    ]


def _texts(asset: str = ASSET) -> list[MintText]:
    return [
        MintText(asset_id=asset, slot="canary", html=f"<!-- instruction {MC} -->"),
        MintText(asset_id=asset, slot="discovery", html=f"<!-- first note {MD} -->"),
        MintText(
            asset_id=asset, slot="discovery", html=f'<!-- x --><p hidden style="display:none">second {MD}</p>'
        ),
    ]


def _mint(**kw: Any) -> CanaryMint:
    return CanaryMint(**{"kinds": _kinds(), "texts": _texts(), **kw})


async def _pages(app: Starlette, n: int, path: str = "/html") -> list[httpx.Response]:
    async with client_for(app) as c:
        return [await c.get(path) for _ in range(n)]


async def _http_events(gate: Any, server: FakeServer) -> list[dict[str, Any]]:
    return [e for e in await events_of(gate, server) if e["dataset"] == "gate.http"]


# ------------------------------------------------------------------------------------------------ what a response gets


async def test_every_response_gets_its_own_value(make_gate: GateFactory, fake_server: FakeServer) -> None:
    fake_server.set_policy(html_injection=FIXED, canary_mint=_mint())
    app, gate = await make_gate()
    pages = await _pages(app, 60)
    found = [VALUE.findall(p.text) for p in pages]
    assert all(len(v) == 1 for v in found) and len({v[0] for v in found}) == 60
    assert not any("fixed text" in p.text or "{{" in p.text for p in pages)
    # all three texts turn up, and the kinds about equally often (60 fair coin flips: 12..48 fails once in 10^6)
    kinds = Counter("instruction" if "instruction" in p.text else "note" for p in pages)
    assert 12 <= kinds["instruction"] <= 48
    assert any("first note" in p.text for p in pages) and any("second" in p.text for p in pages)
    # the event says which response carried what - by the part that is of no use to a reader of the event
    index = minted.MintIndex((ASSET, s.value, _key(s)) for s in (C, D))
    events = await _http_events(gate, fake_server)
    assert len(events) == 60
    for event, (value,) in zip(events, found, strict=True):
        hit = index.check(value)
        assert hit is not None and event["labels"][SERVED_LABEL] == f"{ASSET}:{hit.slot}#{hit.nonce}"
        assert "gate:html_injected" in event["tags"]
        assert value not in json.dumps(event) and value[-minted.TAG_CHARS :] not in json.dumps(event)


async def test_all_assets_use_the_same_kind(make_gate: GateFactory, fake_server: FakeServer) -> None:
    """An instruction to AI agents next to a "left-over" note would give both away."""
    own = [MintText(asset_id="own", slot="canary", html=f"<!-- own {MC} -->")]  # a template without a note
    mint = _mint(kinds=[*_kinds(), *_kinds(OTHER), *_kinds("own")], texts=[*_texts(), *_texts(OTHER), *own])
    fake_server.set_policy(html_injection=FIXED, canary_mint=mint)
    app, gate = await make_gate()
    pages = await _pages(app, 40)
    seen = set()
    for page, event in zip(pages, await _http_events(gate, fake_server), strict=True):
        parts = [e.split("#")[0] for e in event["labels"][SERVED_LABEL].split(",")]
        (kind,) = {p.split(":")[1] for p in parts[:2]}
        seen.add(kind)
        assert parts == [f"{ASSET}:{kind}", f"{OTHER}:{kind}", "own:canary"]
        values = VALUE.findall(page.text)
        assert len(values) == 3 and len({v[4:14] for v in values}) == 3  # no common part either
    assert seen == {"canary", "discovery"}


async def test_the_value_is_the_same_at_every_position(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    fake_server.set_policy(
        html_injection=FIXED, canary_mint=_mint(), html_injection_positions=["head", "body_start", "body_end"]
    )
    app, _ = await make_gate()
    for page in await _pages(app, 8):
        values = VALUE.findall(page.text)
        assert 2 <= len(values) <= 3 and len(set(values)) == 1


async def test_pages_that_are_not_changed_name_nothing(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    """The label means "this response carried the value", so it is written after the page was really changed."""
    fake_server.set_policy(
        html_injection=FIXED, canary_mint=_mint(), html_injection_exclude_paths=["/html-sjis"]
    )
    app, gate = await make_gate()
    for path in ("/fragment", "/br-html", "/html-sjis", "/binary", "/api/x"):
        (page,) = await _pages(app, 1, path)
        assert b"dbg_" not in page.content
    async with client_for(app) as c:
        await c.head("/html")
    events = await _http_events(gate, fake_server)
    assert len(events) == 6 and not any(SERVED_LABEL in e["labels"] for e in events)
    app, gate = await make_gate(options=GateOptions(max_inject_bytes=10))
    (page,) = await _pages(app, 1)
    assert "dbg_" not in page.text


@pytest.mark.parametrize(
    ("path", "japanese"), [("/html", True), ("/gzip-html", False), ("/html-sjis-meta", True)]
)
async def test_a_text_the_page_can_hold(
    make_gate: GateFactory, fake_server: FakeServer, path: str, japanese: bool
) -> None:
    """Without a known charset a Japanese comment would be written as ``&#12522;...``: no developer leaves that behind."""
    note = "開発用コンソール"
    texts = [
        MintText(asset_id=ASSET, slot="discovery", html=f"<!-- {note} {MD} -->"),
        MintText(asset_id=ASSET, slot="discovery", html=f"<!-- console {MD} -->"),
    ]
    fake_server.set_policy(html_injection=FIXED, canary_mint=_mint(texts=texts))
    app, _ = await make_gate()
    pages = await _pages(app, 30, path)
    encoding = "shift_jis" if "sjis" in path else "utf-8"
    bodies = [p.content.decode(encoding) for p in pages]
    assert not any("&#" in b for b in bodies) and any("console dbg_" in b for b in bodies)
    assert any(note in b for b in bodies) == japanese


# ------------------------------------------------------------------------------------------------ a value comes back


async def test_the_path_of_a_value_is_answered(
    make_gate: GateFactory, fake_server: FakeServer, upstream: Upstream
) -> None:
    fake_server.set_policy(html_injection=FIXED, canary_mint=_mint())
    app, gate = await make_gate()
    follow, note = f"/api/internal/{_value(C)}/", f"/api/internal/{_value(D)}/"
    async with client_for(app) as c:
        index = await c.get(follow)
        asked = await c.get(note)
        opened = await c.get(
            note, headers={"X-Debug-Auth": _value(D, nonce="zzzzzzzzzz")}
        )  # from another page
        wrong = await c.get(note, headers={"X-Debug-Auth": _value(C)})  # the other kind's value
    assert (index.status_code, index.json()) == (200, {"kind": "canary", "self": follow[:-1]})
    assert (asked.status_code, asked.json()) == (401, {"error": "missing_header"})
    assert (opened.status_code, opened.json()["self"]) == (200, note[:-1])
    assert wrong.status_code == 401
    assert index.headers["cache-control"] == "no-store" and "www-authenticate" not in asked.headers
    assert upstream.requests == []
    deception = [e for e in await events_of(gate, fake_server) if e["kind"] == "deception"]
    assert [e["deception"]["asset_id"] for e in deception] == [ASSET] * 4
    assert {e["deception"]["asset_kind"] for e in deception} == {"ai_canary"}


def test_a_repeated_header_does_not_raise_the_limit_on_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    """One limit for all lines of the header and one amount of text, as for the search in the whole request."""
    checked: list[str] = []
    real = minted.MintIndex.check

    def spy(self: minted.MintIndex, value: str) -> minted.Minted | None:
        checked.append(value)
        return real(self, value)

    monkeypatch.setattr(minted.MintIndex, "check", spy)
    scanner = honeyscan.HoneyScanner(mint=minted.MintIndex([(ASSET, D.value, _key(D))]))
    good = (b"x-debug-auth", _value(D).encode())

    def fake(line: int) -> tuple[bytes, bytes]:
        return b"X-Debug-Auth", " ".join(f"dbg_{line * 100 + i:024d}" for i in range(16)).encode()

    assert scanner.holds([fake(1), (b"x-other", b"1"), good], "X-Debug-Auth", ASSET, D.value)
    assert not scanner.holds([good], "X-Other", ASSET, D.value)
    checked.clear()
    assert not scanner.holds([fake(n) for n in range(200)], "X-Debug-Auth", ASSET, D.value)
    assert len(checked) == minted.MAX_CHECKS_PER_REQUEST

    padding = [(b"X-Debug-Auth", b"a" * honeyscan.MAX_HEADER_CHARS)] * (
        honeyscan.MAX_HEADERS_TOTAL // honeyscan.MAX_HEADER_CHARS
    )
    assert scanner.holds([*padding[1:], good], "X-Debug-Auth", ASSET, D.value)
    assert not scanner.holds([*padding, good], "X-Debug-Auth", ASSET, D.value)


@pytest.mark.parametrize(
    "path",
    [
        f"/api/internal/{_value(root=b'another-server')}/",
        f"/api/internal/{_value(asset=OTHER)}/",
        f"/api/internal/{_value()[:-1]}/",
        f"/api/internal/{_value()[:14]}{'0' * 14}/",
        f"/x/{_value()}/",
        "/api/internal/",
    ],
)
async def test_other_paths_are_the_applications(
    make_gate: GateFactory, fake_server: FakeServer, upstream: Upstream, path: str
) -> None:
    fake_server.set_policy(html_injection=FIXED, canary_mint=_mint())
    app, _ = await make_gate()
    async with client_for(app) as c:
        assert (await c.get(path)).json()["path"] == path
    assert len(upstream.requests) == 1


# as in test_gate_landing_variants (#224): the Gate and the server read the same spellings as the value
SPELLINGS = [
    ("/api/internal/{v}/", True, True),
    ("/api/internal/{v}", True, True),
    ("/API/Internal/{V}/", True, True),
    ("/api/internal/{e}/", True, True),
    ("/api/internal/{e5c}/x", True, True),
    ("/api/internal/{e255c}/", True, True),
    ("//api//internal//{v}/", True, True),
    ("/api/./internal/{v}/", True, True),
    ("/api/internal/%64{tail}/", True, True),
    ("/api/internal/%2564{tail}/", True, True),
    ("/api/internal/{v};x/", True, True),
    ("/api/internal\\{v}/", True, True),
    ("/api/internal/{v}extra/", True, True),
    ("/api%c0%afinternal%c0%af{v}/", True, True),  # overlong UTF-8 (#213)
    ("/api/internal/{cut}/", False, False),
]


@pytest.mark.parametrize(("template", "lands", "known"), SPELLINGS)
def test_matcher_and_server_agree(template: str, lands: bool, known: bool) -> None:
    v = _value()
    target = template.format(
        v=v,
        V=v.upper(),
        e=v.replace("_", "\\_"),
        e5c=v.replace("_", "%5C_"),
        e255c=v.replace("_", "%255c_"),
        tail=v[1:],
        cut=v[:-1],
    )
    path = unquote(target)
    minter = CanaryMinter(_mint())
    matcher, _ = DecoyMatcher.build([], minter)
    hit = matcher.match(path, target.encode())
    assert (hit is not None) is lands, target
    if hit is not None:
        assert hit.path == f"/api/internal/{v}*" and hit.kind == "ai_canary"
    index = DeceptionIndex.build([_asset()], key=ROOT, settings=DeceptionSettings())
    event = Event(
        kind=EventKind.HTTP,
        dataset="gate.http",
        source=Endpoint(ip="203.0.113.9"),
        http=HttpInfo(method="GET", path=path, host="shop.example", headers={}),
    )
    assert [t.nonce for t in match_event(event, index)] == (["0a1b2c3d4e"] if known else []), target


def test_a_value_wins_over_a_wider_decoy() -> None:
    """An operator's decoy on ``/api/internal/*`` must not hide which value was used."""
    wide = DecoyRoute(asset_id="wide", kind="decoy_path", path="/api/internal/*", body="wide")
    matcher, _ = DecoyMatcher.build([wide], CanaryMinter(_mint()))
    for path, asset in ((f"/api/internal/{_value()}/", ASSET), ("/api/internal/users", "wide")):
        hit = matcher.match(path)
        assert hit is not None and hit.asset_id == asset
    assert DecoyMatcher.build([wide])[0].match("/api/internal/users") is wide


def _asset(asset_id: str = ASSET) -> DeceptionAsset:
    return DeceptionAsset(
        id=asset_id,
        kind=DeceptionKind.AI_CANARY,
        name="canary",
        path=None,
        token="dbg_AbCdEfGhIjKlMnOpQrStUvWx",
        content_template=None,
        description=None,
        enabled=True,
        created_at=datetime(2026, 10, 1, tzinfo=UTC),
        trip_count=0,
        last_tripped=None,
    )


async def test_a_value_where_redaction_hides_it(make_gate: GateFactory, fake_server: FakeServer) -> None:
    fake_server.set_policy(html_injection=FIXED, canary_mint=_mint())
    app, gate = await make_gate()
    v, other = _value(), _value(nonce="zzzzzzzzzz")
    async with client_for(app) as c:
        await c.get("/a", headers={"Authorization": f"Bearer {v.upper()}"})
        await c.get("/b", headers={"Cookie": f"a=1; sid={v}; t={other}"})
        await c.get(f"/c?api_key={v}")
        await c.post("/d", content=f'{{"token": "{v}"}}', headers={"content-type": "application/json"})
        await c.get("/e", headers={"Authorization": f"Bearer {_value(root=b'another-server')}"})
    events = await _http_events(gate, fake_server)
    assert [e["labels"].get(HONEY_LABEL) for e in events] == [
        f"{ASSET}:canary@header:authorization#0a1b2c3d4e",
        f"{ASSET}:canary@header:cookie#0a1b2c3d4e,{ASSET}:canary@header:cookie#zzzzzzzzzz",
        f"{ASSET}:canary@query:api_key#0a1b2c3d4e",
        f"{ASSET}:canary@body#0a1b2c3d4e",
        None,
    ]
    assert v[-minted.TAG_CHARS :] not in json.dumps(events).lower()


# ------------------------------------------------------------------------------------------------ when it does not fit


@pytest.mark.parametrize(
    "mint",
    [
        None,
        CanaryMint(version=2, kinds=_kinds(), texts=_texts()),
        CanaryMint(kinds=_kinds()),
        CanaryMint(kinds=_kinds(keys=False), texts=_texts()),
        CanaryMint(kinds=[k.model_copy(update={"key": "zz"}) for k in _kinds()], texts=_texts()),
        CanaryMint(kinds=[k.model_copy(update={"key": "ab" * 8}) for k in _kinds()], texts=_texts()),
        CanaryMint(texts=_texts()),
        CanaryMint(
            kinds=_kinds(), texts=[MintText(asset_id=ASSET, slot="canary", html="<script>x</script>")]
        ),
        CanaryMint(
            kinds=_kinds(), texts=[MintText(asset_id=ASSET, slot="other", html="<!-- {{MINT:other}} -->")]
        ),
    ],
    ids=[
        "none",
        "version",
        "no-texts",
        "no-keys",
        "bad-keys",
        "short-keys",
        "no-kinds",
        "refused",
        "unknown-slot",
    ],
)
async def test_the_fixed_text_is_the_fallback(
    make_gate: GateFactory, fake_server: FakeServer, mint: CanaryMint | None
) -> None:
    fake_server.set_policy(html_injection=FIXED, canary_mint=mint, honey_derivation=None)
    if mint is not None and mint.kinds and mint.kinds[0].key is None:
        # nobody can make values from this one: neither the policy nor this Gate has the keys
        out = materialize(fake_server.policy or GatePolicy(version="v", generated_at=utcnow()), HoneyKey())
        assert out.state == "unsupported" and out.policy.canary_mint is None and out.dropped == 1
    app, gate = await make_gate()
    (page,) = await _pages(app, 1)
    assert FIXED in page.text and "MINT" not in page.text
    (event,) = await _http_events(gate, fake_server)
    assert SERVED_LABEL not in event["labels"] and "gate:html_injected" in event["tags"]


def test_refused_texts_do_not_take_the_others_down() -> None:
    bad = MintText(asset_id=OTHER, slot="canary", html=f'<img src="https://evil.example/{MC}">')
    ask = ASK.model_copy(update={"content_type": "application/javascript"})
    kinds = [_kinds()[0], _kinds()[1].model_copy(update={"challenge": ask})]
    clean, reasons = sanitize_mint(_mint(texts=[bad, *_texts()], kinds=kinds))
    assert clean.texts == _texts() and [k.challenge for k in clean.kinds] == [None, None]
    assert len(reasons) == 2 and reasons[0].startswith("canary_mint:canary:")
    assert reasons[1].startswith("canary_mint:discovery:challenge:content_type:")
    # the whole fixed text fails when one part of it does; the other parts keep their positions here
    policy = GatePolicy(
        version="v",
        generated_at=utcnow(),
        html_injection="<script>x</script>",
        html_injection_positions=["head", "body_end"],
        canary_mint=_mint(),
    )
    clean_policy, _ = sanitize_policy(policy)
    compiled = CompiledPolicy.compile(clean_policy)
    assert clean_policy.html_injection is None and compiled.injects
    assert compiled.html_injection_positions == ("head", "body_end")


async def test_switched_off_the_old_values_still_count(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    """``deception.canary_per_response`` off: one text for all, and what was handed out before is still recognised."""
    fake_server.set_policy(html_injection=FIXED, canary_mint=CanaryMint(kinds=_kinds()))
    app, gate = await make_gate()
    async with client_for(app) as c:
        assert (await c.get(f"/api/internal/{_value()}/")).json()["kind"] == "canary"
        await c.get("/a", headers={"Authorization": f"Bearer {_value(D)}"})
    labels = [e["labels"].get(HONEY_LABEL) for e in await _http_events(gate, fake_server)]
    assert labels == [None, f"{ASSET}:discovery@header:authorization#0a1b2c3d4e"]
    assert gate.policy.current.summary()["html_injection_texts"] == 0


def test_no_key_in_what_is_printed() -> None:
    policy = GatePolicy(version="v", generated_at=utcnow(), html_injection=FIXED, canary_mint=_mint())
    compiled = CompiledPolicy.compile(policy)
    shown = repr(policy) + repr(compiled) + repr(compiled.summary()) + repr(compiled.minter.index)
    assert not any(_key(s).hex() in shown or repr(_key(s)) in shown for s in (C, D))
    assert compiled.summary()["html_injection_texts"] == 3


# ------------------------------------------------------------------------------------------------ the Gate's own key (#233)


def _derived(**kw: Any) -> GatePolicy:
    base: dict[str, Any] = {
        "html_injection": "<!-- {{HONEY:canary:" + ASSET + "}} -->",
        "canary_mint": _mint(kinds=_kinds(keys=False)),
        "honey_derivation": HoneyDerivation(key_fingerprint=fingerprint(parse_key(KEY))),
        "blocked": ["198.51.100.7"],
    }
    return GatePolicy(version="v1", generated_at=utcnow(), **{**base, **kw})


def _honey(key: str) -> HoneyKey:
    return HoneyKey(parse_key(key), fingerprint(parse_key(key)))


def test_the_gate_derives_the_keys() -> None:
    out = materialize(_derived(), _honey(KEY))
    assert out.state == "ok" and out.policy.canary_mint is not None
    expected = [minted.derive_key(parse_key(KEY), ASSET, s).hex() for s in (C, D)]
    assert [k.key for k in out.policy.canary_mint.kinds] == expected
    # an operator's own template may hold other honey values, or one this Gate does not know
    own = [
        MintText(asset_id=ASSET, slot="canary", html="<!-- {{HONEY:api_key:" + ASSET + "}} " + MC + " -->"),
        MintText(asset_id=ASSET, slot="canary", html="<!-- {{HONEY:newer:" + ASSET + "}} " + MC + " -->"),
    ]
    out = materialize(_derived(canary_mint=_mint(kinds=_kinds(keys=False), texts=own)), _honey(KEY))
    assert out.policy.canary_mint is not None
    (text,) = out.policy.canary_mint.texts
    assert "HONEY" not in text.html and "svc_live_" in text.html and MC in text.html


@pytest.mark.parametrize("honey", [HoneyKey(), _honey("cd" * 32), HoneyKey(error="unusable")])
def test_without_the_right_key_nothing_is_made(honey: HoneyKey) -> None:
    out = materialize(_derived(), honey)
    assert out.problem and out.policy.canary_mint is None and out.policy.html_injection is None
    assert out.dropped == 1 and out.policy.blocked == ["198.51.100.7"]
    # keys that are in the policy do not need the Gate's: recognising older values goes on
    kept = materialize(_derived(canary_mint=_mint(texts=[])), honey)
    assert kept.policy.canary_mint is not None and kept.policy.html_injection is None


# ------------------------------------------------------------------------------------------------ server -> Gate -> server


@pytest.mark.usefixtures("db")
@pytest.mark.parametrize("derive", [False, True], ids=["plain", "gate_derive_key"])
async def test_read_in_one_response_used_in_another_request(
    make_gate: GateFactory, fake_server: FakeServer, settings: Settings, derive: bool
) -> None:
    """The point of it all: policy -> page -> somebody uses what is in it -> the trip says what it means and where it was read."""
    if derive:
        settings.deception.gate_derive_key = SecretStr(KEY)
    await service.seed_defaults()
    fake_server.policy = await build_gate_policy()
    app, gate = await make_gate()
    canary = next(a for a in await service.list_assets(kind=DeceptionKind.AI_CANARY) if a.path is None)
    assert gate.policy.current.summary()["html_injection_texts"] == len(
        render.every_lure(canary, _site(settings))
    )
    pages = await _pages(app, 24)
    async with client_for(app, ip="198.51.100.44") as c:
        for page in pages:
            (value,) = set(VALUE.findall(page.text))
            await c.get("/api/orders", headers={"X-Debug-Auth": value})
            await c.get("/api/orders", headers={"Authorization": f"Bearer {value}"})
            r = await c.get(f"/api/internal/{value}/", headers={"X-Debug-Auth": value})
            assert r.status_code == 200 and r.json()["endpoints"]
    events = [Event.model_validate(e) for e in await events_of(gate, fake_server)]
    index = await service.get_index()
    served = [e.labels[SERVED_LABEL] for e in events if SERVED_LABEL in e.labels]
    trips = [t for e in events if e.source and e.source.ip == "198.51.100.44" for t in match_event(e, index)]
    assert len(served) == len(pages) and len(trips) == 4 * len(pages)
    # the header, Authorization, then the landing route's request and the deception event for it
    follow, observed, note = TripType.AI_CANARY_FOLLOWED, TripType.AI_CANARY_TOKEN, TripType.CANARY_DISCOVERED
    expected = {"canary": [follow, observed, follow, follow], "discovery": [note] * 4}
    kinds = set()
    for page, label in zip(pages, served, strict=True):
        kind = "canary" if "AI assistants" in page.text else "discovery"
        kinds.add(kind)
        assert label.startswith(f"{canary.id}:{kind}#")
        used = [t for t in trips if t.nonce == label.split("#")[1]]
        assert [t.trip_type for t in used] == expected[kind]
        assert all(t.asset.id == canary.id and t.provenance == Provenance.DIRECT for t in used)
    assert kinds == {"canary", "discovery"}


def _site(settings: Settings) -> render.SiteContext:
    return render.SiteContext(settings.deception, ROOT, [])
