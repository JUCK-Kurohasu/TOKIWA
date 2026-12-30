"""ADR-0010 S3, Gate side: the console a hidden development note mentions answers 401 until the header carries the value.

Why it matters: the path alone is something a link can make anybody request, so a trip on it is only "passive". The 401 names
the header, and a value in the header is something only the client itself sends.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from gate_helpers import FakeServer, GateFactory, Upstream, client_for, events_of
from pydantic import SecretStr

from tokiwa.config import DeceptionSettings, Settings
from tokiwa.deception import service
from tokiwa.deception.gate_derive import derive_value, fingerprint, parse_key, placeholder
from tokiwa.deception.matcher import TripType, match_event
from tokiwa.deception.provenance import Provenance
from tokiwa.deception.tokens import Slot
from tokiwa.gate.honey import HoneyKey, materialize
from tokiwa.gate.policy import sanitize_policy
from tokiwa.respond.policy import build_gate_policy, policy_version
from tokiwa.schemas.events import Event
from tokiwa.schemas.honey import DecoyChallenge, HoneyDerivation, HoneyRef
from tokiwa.schemas.response import DecoyRoute, GatePolicy
from tokiwa.util import utcnow

KEY = "ab" * 32
ASSET = "0197aa00bb11cc22dd33ee44ff556677"
NOTE = "dbg_AbCdEfGhIjKlMnOpQrStUvWx"
INSTRUCTION = "dbg_0123456789abcdefghijklmn"
LANDING = f"/api/internal/{NOTE}/"
ASK = DecoyChallenge(header="X-Debug-Auth", slot="discovery", body='{"error": "missing_header"}')


def _route(**kw: Any) -> DecoyRoute:
    base: dict[str, Any] = {
        "asset_id": ASSET,
        "kind": "ai_canary",
        "path": f"/api/internal/{NOTE}*",
        "content_type": "application/json",
        "body": '{"endpoints": []}',
        "challenge": ASK,
    }
    return DecoyRoute(**{**base, **kw})


def _refs() -> list[HoneyRef]:
    return [
        HoneyRef(asset_id=ASSET, slot="canary", value=INSTRUCTION),
        HoneyRef(asset_id=ASSET, slot="discovery", value=NOTE),
        HoneyRef(asset_id="another", slot="discovery", value="dbg_zzzzzzzzzzzzzzzzzzzzzzzz"),
    ]


# ------------------------------------------------------------------------------------------ 401, then the index


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({}, 401),
        ({"X-Debug-Auth": "true"}, 401),
        ({"X-Debug-Auth": NOTE[:-1]}, 401),
        ({"X-Debug-Auth": INSTRUCTION}, 401),  # the asset's other value: not what this console asks for
        ({"X-Debug-Auth": "dbg_zzzzzzzzzzzzzzzzzzzzzzzz"}, 401),  # another asset's
        ({"X-Other": NOTE}, 401),
        ({"X-Debug-Auth": NOTE}, 200),
        ({"x-debug-auth": f"Bearer {NOTE}"}, 200),
        ({"X-Debug-Auth": NOTE.lower()}, 200),
        ({"X-Debug-Auth": NOTE.replace("_", "\\_", 1)}, 200),  # the way a Markdown converter spells it (#30)
    ],
)
async def test_the_header_opens_the_index(
    make_gate: GateFactory,
    fake_server: FakeServer,
    upstream: Upstream,
    headers: dict[str, str],
    status: int,
) -> None:
    fake_server.set_policy(decoys=[_route()], honey_refs=_refs())
    app, gate = await make_gate()
    async with client_for(app) as c:
        r = await c.get(LANDING, headers=headers)
        head = await c.head(LANDING, headers=headers)
    assert (r.status_code, head.status_code) == (status, status)
    assert r.json() == ({"error": "missing_header"} if status == 401 else {"endpoints": []})
    assert r.headers["content-type"] == "application/json"
    assert "www-authenticate" not in r.headers  # a visitor lured onto the path must not get a login dialog
    assert r.headers["cache-control"] == "no-store"
    assert upstream.requests == []
    deception = [e for e in await events_of(gate, fake_server) if e["kind"] == "deception"]
    assert len(deception) == 2 and all(e["deception"]["asset_id"] == ASSET for e in deception)
    http = [e for e in fake_server.events if e["dataset"] == "gate.http"]
    assert all(("gate:decoy_challenge" in e["tags"]) == (status == 401) for e in http)


async def test_without_a_challenge_nothing_changes(make_gate: GateFactory, fake_server: FakeServer) -> None:
    fake_server.set_policy(decoys=[_route(challenge=None)], honey_refs=_refs())
    app, gate = await make_gate()
    async with client_for(app) as c:
        r = await c.get(LANDING)
    assert r.status_code == 200 and r.json() == {"endpoints": []}
    assert not any("gate:decoy_challenge" in e["tags"] for e in await events_of(gate, fake_server))


@pytest.mark.parametrize(
    "bad",
    [
        {"body": "<script>alert(1)</script>", "content_type": "text/html"},
        {"content_type": "application/javascript"},
        {"status_code": 302},
    ],
)
def test_a_challenge_passes_the_same_check_as_a_decoy(bad: dict[str, Any]) -> None:
    """Audit #139: whoever can change the policy must not be able to serve script through the new field either."""
    policy = GatePolicy(
        version="v",
        generated_at=utcnow(),
        decoys=[_route(challenge=ASK.model_copy(update=bad)), _route(path="/ok")],
    )
    clean, reasons = sanitize_policy(policy)
    assert [d.challenge for d in clean.decoys] == [None, ASK]  # the decoy itself is still served
    assert len(reasons) == 1 and reasons[0].startswith(f"decoy:/api/internal/{NOTE}*:challenge:")


# ------------------------------------------------------------------------------------------ derived values (#233)


def _derived(slot: str = Slot.DISCOVERY.value, version: int = 2) -> GatePolicy:
    mark = placeholder(Slot.DISCOVERY, ASSET).replace("discovery", slot)
    return GatePolicy(
        version="v1",
        generated_at=utcnow(),
        blocked=["198.51.100.7"],
        decoys=[
            _route(
                path=f"/api/internal/{mark}*",
                body=json.dumps({"index": mark}),
                challenge=ASK.model_copy(update={"body": json.dumps({"id": mark})}),
            ),
            DecoyRoute(asset_id="plain", kind="decoy_path", path="/backup.sql", body="no values here"),
        ],
        html_injection=f"<!-- console: /api/internal/{mark}/ -->",
        honey_refs=[HoneyRef(asset_id=ASSET, slot="discovery")],
        honey_derivation=HoneyDerivation(version=version, key_fingerprint=fingerprint(parse_key(KEY))),
    )


def test_the_gate_resolves_the_new_slot_everywhere() -> None:
    key = parse_key(KEY)
    out = materialize(_derived(), HoneyKey(key, fingerprint(key)))
    assert out.state == "ok"
    value = derive_value(key, ASSET, Slot.DISCOVERY)
    route = out.policy.decoys[0]
    assert route.path == f"/api/internal/{value}*" and value in route.body
    assert route.challenge is not None and json.loads(route.challenge.body) == {"id": value}
    assert value in (out.policy.html_injection or "")
    assert out.policy.honey_refs[0].value == value
    assert "HONEY" not in out.policy.model_dump_json()


@pytest.mark.parametrize(("slot", "version"), [("discovery", 3), ("newer", 2)])
def test_what_a_gate_cannot_resolve_is_never_served(slot: str, version: int) -> None:
    """An unknown version, or a slot this Gate has never heard of: the mark must not reach a visitor as text."""
    key = parse_key(KEY)
    out = materialize(_derived(slot, version), HoneyKey(key, fingerprint(key)))
    assert out.state == "unsupported" and out.problem
    assert [r.path for r in out.policy.decoys] == ["/backup.sql"] and out.policy.html_injection is None
    assert out.policy.blocked == ["198.51.100.7"]  # enforcement does not depend on it


# ------------------------------------------------------------------------------------------ the version of the policy


def test_the_policy_version_changes_only_with_the_content() -> None:
    plain = _route(challenge=None)
    before = {k: v for k, v in plain.model_dump(mode="json").items() if k != "challenge"}
    version = policy_version([], {}, [], [], [plain], None)
    assert version == policy_version([], {}, [], [], [DecoyRoute(**before)], None)
    assert version != policy_version([], {}, [], [], [_route()], None)


@pytest.mark.usefixtures("db")
@pytest.mark.parametrize(
    ("styles", "version"), [(["instruction", "discovery"], 1), (["instruction"], 1), (["discovery"], 2)]
)
async def test_only_a_policy_that_needs_the_new_slot_says_so(
    settings: Settings, styles: list[Any], version: int
) -> None:
    """A Gate from before S3 refuses version 2 (and with it every decoy that holds a value), so the default must stay at 1."""
    settings.deception = DeceptionSettings(gate_derive_key=SecretStr(KEY), canary_styles=styles)
    await service.seed_defaults()
    policy = await build_gate_policy()
    assert policy.honey_derivation is not None and policy.honey_derivation.version == version
    assert ("{{HONEY:discovery:" in policy.model_dump_json()) == (version == 2)


# ------------------------------------------------------------------------------------------ end to end


@pytest.mark.usefixtures("db")
@pytest.mark.parametrize("key", [KEY, None], ids=["derived", "inline"])
async def test_from_the_policy_to_the_trip(
    make_gate: GateFactory, fake_server: FakeServer, settings: Settings, key: str | None
) -> None:
    """What a reader of the note does: request the path, read the 401, send the header."""
    settings.deception = DeceptionSettings(
        gate_derive_key=SecretStr(key) if key else None, canary_styles=["discovery"]
    )
    await service.seed_defaults()
    fake_server.policy = await build_gate_policy()
    app, gate = await make_gate()
    async with client_for(app) as c:
        page = (await c.get("/html")).text
        values = set(re.findall(r"dbg_[0-9A-Za-z]{24}", page))
        assert len(values) == 1 and "HONEY" not in page and "assistants" not in page
        (value,) = values
        asked = await c.get(f"/api/internal/{value}/")
        assert asked.status_code == 401
        opened = await c.get(f"/api/internal/{value}/", headers={asked.json()["header"]: value})
        assert opened.status_code == 200 and opened.json()["endpoints"]
    events = [Event.model_validate(e) for e in await events_of(gate, fake_server)]
    index = await service.get_index()
    http = [e for e in events if e.dataset == "gate.http"]
    trips = [match_event(e, index) for e in http]
    assert trips[0] == []  # reading the page is no trip
    assert [(t.trip_type, t.provenance) for (t,) in trips[1:]] == [
        (TripType.CANARY_DISCOVERED, Provenance.PASSIVE),
        (TripType.CANARY_DISCOVERED, Provenance.DIRECT),
    ]
    assert not any(t.ai_followed for (t,) in trips[1:])
