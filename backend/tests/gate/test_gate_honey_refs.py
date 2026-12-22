"""Gate pre-redaction matching, server + Gate end to end (#29, ADR-0010 S2).

Pinned here: the policy lists a honey value only where the policy already shows it (plain mode) or not at all (derive
mode); the policy version does not move for a policy without refs; the Gate finds the values in the raw request, the
event carries a value-free label, and ``deception.trip`` turns it into the right classification.
"""

from __future__ import annotations

import json

import pytest
from gate_helpers import FakeServer, GateFactory, client_for, events_of
from pydantic import SecretStr

from tokiwa.config import Settings
from tokiwa.deception import service
from tokiwa.deception.gate_derive import derive_value, parse_key
from tokiwa.deception.honey_label import HONEY_LABEL
from tokiwa.deception.matcher import Provenance, TripType, match_event
from tokiwa.deception.tokens import Slot
from tokiwa.respond.policy import build_gate_policy, policy_version
from tokiwa.schemas.events import Event
from tokiwa.schemas.honey import HoneyRef
from tokiwa.schemas.response import GatePolicy

KEY = "ab" * 32


def _served_text(policy: GatePolicy) -> str:
    parts = [policy.html_injection or ""]
    for r in policy.decoys:
        parts += [r.path, r.body, *r.headers.values()]
    return "\n".join(parts)


@pytest.mark.usefixtures("db")
async def test_plain_mode_refs_are_values_the_policy_already_shows() -> None:
    await service.seed_defaults()
    policy = await build_gate_policy()
    assert policy.honey_refs and policy.decoys
    text = _served_text(policy)
    assert all(r.value and r.value in text for r in policy.honey_refs)  # no new exposure, mechanically
    assert {r.slot for r in policy.honey_refs} <= {s.value for s in Slot}
    # a value the decoys do not render is not listed: the AWS secret of a plain API-key asset, labyrinth seeds
    assets = {a.id: a for a in await service.list_assets()}
    for r in policy.honey_refs:
        assert assets[r.asset_id].kind != "labyrinth"
    all_values = set()
    from tokiwa.deception.tokens import derive_key, honey_values

    for a in assets.values():
        all_values |= {v for v in honey_values(a.kind, a.token or "", derive_key()).values()}  # type: ignore[arg-type]
    listed = {r.value for r in policy.honey_refs}
    assert listed < all_values  # strictly fewer: unrendered slots stay out


@pytest.mark.usefixtures("db")
async def test_derive_mode_refs_carry_no_value(settings: Settings) -> None:
    settings.deception.gate_derive_key = SecretStr(KEY)
    await service.seed_defaults()
    policy = await build_gate_policy()
    assert policy.honey_refs and all(r.value is None for r in policy.honey_refs)
    blob = policy.model_dump_json()
    for a in await service.list_assets():
        for slot in Slot:
            assert derive_value(parse_key(KEY), a.id, slot) not in blob
    # placeholders are what the decoys carry: only slots that occur in them are listed
    texts = _served_text(policy)
    for r in policy.honey_refs:
        assert "{{HONEY:" + r.slot + ":" + r.asset_id + "}}" in texts


def test_policy_version_is_unchanged_without_refs_and_moves_with_them() -> None:
    base = policy_version([], {}, {}, [], [], None)
    assert policy_version([], {}, {}, [], [], None, honey_refs=[]) == base
    ref = HoneyRef(asset_id="a1", slot="canary", value=None)
    assert policy_version([], {}, {}, [], [], None, honey_refs=[ref]) != base


@pytest.mark.usefixtures("db")
async def test_plain_mode_end_to_end(make_gate: GateFactory, fake_server: FakeServer) -> None:
    await service.seed_defaults()
    fake_server.policy = await build_gate_policy()
    app, gate = await make_gate()
    assets = {a.id: a for a in await service.list_assets()}
    env = next(a for a in assets.values() if a.path == "/.env")
    refs = {(r.asset_id, r.slot): r.value for r in fake_server.policy.honey_refs}
    key_value = next(v for (aid, s), v in refs.items() if aid == env.id and s == "api_key")
    canary_asset = next(a for a in assets.values() if a.kind == "ai_canary" and not a.path)
    canary = refs[(canary_asset.id, "canary")]
    assert key_value and canary
    async with client_for(app) as c:
        await c.get("/api/orders", headers={"Authorization": f"Bearer {key_value}"})
        await c.get("/api/orders", headers={"X-Debug-Auth": f"Bearer {canary}"})
        await c.get("/api/orders", headers={"Cookie": f"sid={canary}"})
        await c.get(f"/api/orders?api_key={key_value}")
        await c.get("/api/orders?q=1", headers={"Authorization": "Bearer unrelated-token-1234567890"})
    sent = [Event.model_validate(e) for e in await events_of(gate, fake_server)]
    index = await service.get_index()
    by_label = {}
    for ev in sent:
        label = ev.labels.get(HONEY_LABEL)
        assert label is None or (key_value not in label and canary not in label)
        by_label[label] = [(t.trip_type, t.provenance) for t in match_event(ev, index)]
    assert by_label[f"{env.id}:api_key@header:authorization"] == [(TripType.HONEYTOKEN, Provenance.DIRECT)]
    assert by_label[f"{canary_asset.id}:canary@header:x-debug-auth"] == [
        (TripType.AI_CANARY_FOLLOWED, Provenance.DIRECT)
    ]
    assert by_label[f"{canary_asset.id}:canary@header:cookie"] == [
        (TripType.AI_CANARY_TOKEN, Provenance.DIRECT)
    ]
    assert by_label[f"{env.id}:api_key@query:api_key"] == [(TripType.HONEYTOKEN, Provenance.DIRECT)]
    assert by_label[None] == []  # the unrelated bearer token: no label, no trip


@pytest.mark.usefixtures("db")
async def test_derive_mode_end_to_end(
    make_gate: GateFactory, fake_server: FakeServer, settings: Settings
) -> None:
    settings.deception.gate_derive_key = SecretStr(KEY)
    await service.seed_defaults()
    fake_server.policy = await build_gate_policy()
    assert fake_server.policy.honey_refs
    app, gate = await make_gate()
    assert len(gate.policy.current.honey) == len(fake_server.policy.honey_refs)
    env = next(a for a in await service.list_assets() if a.path == "/.env")
    value = derive_value(parse_key(KEY), env.id, Slot.API_KEY)
    async with client_for(app) as c:
        await c.get("/api/orders", headers={"X-API-Key": value})
    sent = [Event.model_validate(e) for e in await events_of(gate, fake_server)]
    assert sent[-1].labels[HONEY_LABEL] == f"{env.id}:api_key@header:x-api-key"
    assert value not in json.dumps([e.model_dump(mode="json") for e in sent])
    assert [t.trip_type for t in match_event(sent[-1], await service.get_index())] == [TripType.HONEYTOKEN]


async def test_policy_without_honey_values_does_nothing(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    fake_server.set_policy(blocked=["198.51.100.9"])
    app, gate = await make_gate()
    assert not gate.policy.current.honey
    async with client_for(app) as c:
        await c.get(
            "/api/orders", headers={"Authorization": "Bearer svc_live_abcdefghijklmnopqrstuvwxyz012345"}
        )
    assert all(HONEY_LABEL not in e["labels"] for e in await events_of(gate, fake_server))


async def test_derive_refs_without_a_key_are_dropped(make_gate: GateFactory, fake_server: FakeServer) -> None:
    from tokiwa.deception.gate_derive import placeholder
    from tokiwa.schemas.honey import HoneyDerivation
    from tokiwa.schemas.response import DecoyRoute

    aid = "0197aa00bb11cc22dd33ee44ff556677"
    fake_server.set_policy(
        decoys=[
            DecoyRoute(asset_id=aid, kind="decoy_path", path="/.env", body=placeholder(Slot.API_KEY, aid))
        ],
        honey_derivation=HoneyDerivation(key_fingerprint="00000000"),
        honey_refs=[HoneyRef(asset_id=aid, slot="api_key")],
    )
    _, gate = await make_gate()  # this Gate has no derive key
    assert not gate.policy.current.honey and not gate.policy.current.decoys
