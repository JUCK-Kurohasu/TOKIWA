"""Gate pre-redaction matching (#29, ADR-0010 S2): scanner, label, and what the matcher makes of it (pure, no DB)."""

from __future__ import annotations

import base64
import time
from collections.abc import Callable
from typing import Any

import pytest

from tokiwa.config import DeceptionSettings, RedactionSettings
from tokiwa.deception.honey_label import HONEY_LABEL, HoneyHit, format_label, parse_label, trusted_hits
from tokiwa.deception.matcher import DeceptionIndex, Provenance, TripType, match_event
from tokiwa.deception.tokens import Flavor, Slot, honey_values
from tokiwa.gate.capture import BodyCapture, EventBuilder, Exchange
from tokiwa.gate.honeyscan import HoneyScanner
from tokiwa.schemas.events import Event
from tokiwa.schemas.honey import HoneyRef
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind

KEY = b"unit-test-derive-key"
MakeAsset = Callable[..., DeceptionAsset]


def _refs(asset: DeceptionAsset) -> list[HoneyRef]:
    values = honey_values(DeceptionKind(asset.kind), asset.token or "", KEY)
    return [HoneyRef(asset_id=asset.id, slot=s.value, value=v) for s, v in values.items()]


def _builder(*assets: DeceptionAsset) -> EventBuilder:
    scanner = HoneyScanner([r for a in assets for r in _refs(a)])
    return EventBuilder(
        sensor_id="gate-1", capture_body_bytes=4096, redaction=RedactionSettings(), honey=lambda: scanner
    )


def _event(
    builder: EventBuilder,
    *,
    path: str = "/api/x",
    query: str = "",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    method: str = "GET",
    raw_headers: list[tuple[bytes, bytes]] | None = None,
) -> Event:
    raw = raw_headers if raw_headers is not None else [(b"host", b"app.lab")]
    raw = raw + [(k.encode(), v.encode()) for k, v in (headers or {}).items()]
    ex = Exchange(
        method=method,
        scheme="http",
        path=path,
        query=query,
        raw_headers=raw,
        client_ip="203.0.113.7",
        client_port=4000,
    )
    ex.body = BodyCapture(4096, 1024)
    ex.body.complete = True
    if body:
        ex.body.feed(body)
        ex.body.complete = True
    ex.status = 200
    return builder.build(ex)[0]


def _index(*assets: DeceptionAsset, **overrides: Any) -> DeceptionIndex:
    return DeceptionIndex.build(list(assets), key=KEY, settings=DeceptionSettings(**overrides))


def _trips(event: Event, index: DeceptionIndex) -> list[tuple[TripType, Provenance]]:
    return [(t.trip_type, t.provenance) for t in match_event(event, index)]


@pytest.fixture
def api(make_asset: MakeAsset) -> DeceptionAsset:
    return make_asset(DeceptionKind.HONEYTOKEN, "/.env", flavor=Flavor.API_KEY)


@pytest.fixture
def canary(make_asset: MakeAsset) -> DeceptionAsset:
    return make_asset(DeceptionKind.AI_CANARY, None)


def _api_key(a: DeceptionAsset) -> str:
    return honey_values(DeceptionKind(a.kind), a.token or "", KEY)[Slot.API_KEY]


def _canary(a: DeceptionAsset) -> str:
    return honey_values(DeceptionKind(a.kind), a.token or "", KEY)[Slot.CANARY]


# --------------------------------------------------------------------------------------------- where it is found


@pytest.mark.parametrize(
    ("kind", "build", "where"),
    [
        ("bearer", lambda v: {"headers": {"Authorization": f"Bearer {v}"}}, "header:authorization"),
        ("cookie", lambda v: {"headers": {"Cookie": f"a=1; session={v}; b=2"}}, "header:cookie"),
        ("x-api-key", lambda v: {"headers": {"X-API-Key": v}}, "header:x-api-key"),
        ("query", lambda v: {"query": f"x=1&api_key={v}"}, "query:api_key"),
        ("query-enc", lambda v: {"query": f"api_key={v[:6]}%{ord(v[6]):02X}{v[7:]}"}, "query:api_key"),
        (
            "basic",
            lambda v: {
                "headers": {"Authorization": "Basic " + base64.b64encode(f"svc:{v}".encode()).decode()}
            },
            "header:authorization",
        ),
        ("body", lambda v: {"method": "POST", "body": f'{{"token": "{v}"}}'.encode()}, "body"),
    ],
)
def test_decoy_api_key_is_found_where_redaction_hides_it(
    api: DeceptionAsset, kind: str, build: Callable[[str], dict[str, Any]], where: str
) -> None:
    value = _api_key(api)
    ev = _event(_builder(api), **build(value))
    label = ev.labels[HONEY_LABEL]
    assert label == f"{api.id}:api_key@{where}"
    assert value not in label and value.lower() not in label.lower()
    assert (
        value not in ev.model_dump_json()
    )  # the redacted event does not carry it either (the label is all there is)
    assert _trips(ev, _index(api)) == [(TripType.HONEYTOKEN, Provenance.DIRECT)]


def test_matcher_without_the_label_sees_nothing(api: DeceptionAsset) -> None:
    """The point of #29: the redacted event alone does not trip."""
    ev = _event(_builder(api), headers={"Authorization": f"Bearer {_api_key(api)}"})
    del ev.labels[HONEY_LABEL]
    assert _trips(ev, _index(api)) == []


def test_header_past_the_captured_64_is_found(api: DeceptionAsset) -> None:
    filler = [(f"x-pad-{i}".encode(), b"1") for i in range(100)]
    ev = _event(
        _builder(api), raw_headers=[(b"host", b"app.lab"), *filler, (b"x-late", _api_key(api).encode())]
    )
    assert ev.labels[HONEY_LABEL] == f"{api.id}:api_key@header:x-late"
    assert "x-late" not in (ev.http.headers if ev.http else {})  # not even in the event


# ----------------------------------------------------------------------------------------- AI canary classification


def test_canary_in_the_canary_header_with_bearer_prefix_is_followed(canary: DeceptionAsset) -> None:
    ev = _event(_builder(canary), headers={"X-Debug-Auth": f"Bearer {_canary(canary)}"})
    assert ev.http is not None and ev.http.headers["x-debug-auth"].startswith("[REDACTED")
    assert _trips(ev, _index(canary)) == [(TripType.AI_CANARY_FOLLOWED, Provenance.DIRECT)]
    trip = match_event(ev, _index(canary))[0]
    assert trip.ai_followed and trip.gate_label


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"headers": {"Authorization": "Bearer {v}"}}, (TripType.AI_CANARY_TOKEN, Provenance.DIRECT)),
        ({"headers": {"Cookie": "debug={v}"}}, (TripType.AI_CANARY_TOKEN, Provenance.DIRECT)),
        # query / body are positions a link or a form can fill: passive, as for a visible value
        ({"query": "debugToken={v}"}, (TripType.AI_CANARY_TOKEN, Provenance.PASSIVE)),
        ({"query": "auth={v}"}, (TripType.AI_CANARY_TOKEN, Provenance.PASSIVE)),
        (
            {"method": "POST", "body": b'{"debug_auth": "{v}"}'},
            (TripType.AI_CANARY_TOKEN, Provenance.PASSIVE),
        ),
    ],
)
def test_canary_elsewhere_follows_the_existing_provenance_rules(
    canary: DeceptionAsset, kwargs: dict[str, Any], expected: tuple[TripType, Provenance]
) -> None:
    v = _canary(canary)

    def fill(x: Any) -> Any:
        if isinstance(x, dict):
            return {k: fill(y) for k, y in x.items()}
        if isinstance(x, bytes):
            return x.replace(b"{v}", v.encode())
        return x.replace("{v}", v) if isinstance(x, str) else x

    ev = _event(_builder(canary), **fill(kwargs))
    assert HONEY_LABEL in ev.labels
    got = _trips(ev, _index(canary))
    assert got and got[0][1] == expected[1]
    assert got[0][0] == expected[0]


def test_link_preview_bot_makes_a_query_hit_passive(api: DeceptionAsset) -> None:
    ev = _event(
        _builder(api), query=f"api_key={_api_key(api)}", headers={"User-Agent": "Slackbot-LinkExpanding 1.0"}
    )
    assert _trips(ev, _index(api)) == [(TripType.HONEYTOKEN, Provenance.PASSIVE)]
    ev2 = _event(
        _builder(api),
        headers={"Authorization": f"Bearer {_api_key(api)}", "User-Agent": "Slackbot-LinkExpanding 1.0"},
    )
    assert _trips(ev2, _index(api)) == [(TripType.HONEYTOKEN, Provenance.DIRECT)]


def test_visible_and_masked_use_of_one_value_is_one_trip(api: DeceptionAsset) -> None:
    v = _api_key(api)
    ev = _event(_builder(api), query=f"ref={v}", headers={"Authorization": f"Bearer {v}"})
    trips = match_event(ev, _index(api))
    assert len(trips) == 1
    assert sorted({m.field for m in trips[0].matches}) == ["http.headers.authorization", "http.query"]
    # the same position seen twice (visible and in the label) is one match
    ev2 = _event(_builder(api), headers={"X-Internal-Key": v})
    ev2.labels[HONEY_LABEL] = f"{api.id}:api_key@header:x-internal-key"
    assert len(match_event(ev2, _index(api))[0].matches) == 1


def test_strongest_classification_across_label_and_visible(canary: DeceptionAsset) -> None:
    v = _canary(canary)
    ev = _event(_builder(canary), query=f"ref={v}", headers={"X-Debug-Auth": f"Bearer {v}"})
    assert _trips(ev, _index(canary)) == [(TripType.AI_CANARY_FOLLOWED, Provenance.DIRECT)]


# ----------------------------------------------------------------------------------------------- trust and robustness


def test_label_of_an_untrusted_event_is_ignored(api: DeceptionAsset) -> None:
    ev = _event(_builder(api), headers={"Authorization": f"Bearer {_api_key(api)}"})
    index = _index(api)
    assert len(match_event(ev, index)) == 1
    ev.labels["ingest.trust"] = "low"
    assert match_event(ev, index) == []
    ev.labels.pop("ingest.trust")
    ev.dataset = "custom.http"
    assert match_event(ev, index) == []
    assert trusted_hits("custom.http", {HONEY_LABEL: f"{api.id}:api_key@body"}) == []


def test_unknown_asset_slot_and_garbage_are_ignored(api: DeceptionAsset) -> None:
    ev = _event(_builder(api))
    for label in (
        "nope:api_key@body",
        f"{api.id}:bogus@body",
        f"{api.id}:api_key@elsewhere",
        "x" * 5000,
        ",,,",
        f"{api.id}:api_key@header:{'a' * 80}",
    ):
        ev.labels[HONEY_LABEL] = label
        assert match_event(ev, _index(api)) == [], label


def test_label_roundtrip_and_bounds() -> None:
    hits = [HoneyHit("a" * 32, "api_key", f"header:{'h' * 48}") for _ in range(3)] + [
        HoneyHit(f"{i:032x}", "canary", "body") for i in range(40)
    ]
    label = format_label(hits)
    assert len(label) <= 512 and len(parse_label(label)) <= 12
    assert parse_label(label)[0] == hits[0]


def test_names_are_sanitised_and_never_echo_a_value(api: DeceptionAsset) -> None:
    v = _api_key(api)
    ev = _event(
        _builder(api),
        raw_headers=[(f"x-{v}".encode(), v.encode()), (b"x:weird,name@", v.encode())],
        query=f"{v}=1&a%2Cb={v}",
    )
    label = ev.labels[HONEY_LABEL]
    assert v.lower() not in label.lower()
    assert all(c.isalnum() or c in ":@,_.-" for c in label)
    assert len(parse_label(label)) == len(label.split(","))


def test_no_honey_values_means_no_work_and_no_label(api: DeceptionAsset) -> None:
    builder = EventBuilder(
        sensor_id="g", capture_body_bytes=4096, redaction=RedactionSettings(), honey=lambda: HoneyScanner()
    )
    ev = _event(builder, headers={"Authorization": f"Bearer {_api_key(api)}"})
    assert HONEY_LABEL not in ev.labels and "gate:honey_ref" not in ev.tags
    plain = EventBuilder(sensor_id="g", capture_body_bytes=4096, redaction=RedactionSettings())
    assert HONEY_LABEL not in _event(plain, headers={"X-API-Key": _api_key(api)}).labels
    assert not HoneyScanner(
        [HoneyRef(asset_id="a", slot="api_key", value=None)]
    )  # derive mode without a value


def test_scan_is_bounded_on_big_input(api: DeceptionAsset) -> None:
    v = _api_key(api)
    builder = _builder(api)
    t0 = time.perf_counter()
    ev = _event(
        builder,
        method="POST",
        query="a=" + "svc_live_" * 6000,
        headers={"cookie": "svc_live_x=" * 5000, "x-big": "a" * 100_000},
        body=(b"svc_live_" * 100_000) + v.encode() + b"y" * 20_000,
        raw_headers=[(b"host", b"h")] + [(f"h{i}".encode(), b"svc_live_a" * 100) for i in range(3000)],
    )
    assert time.perf_counter() - t0 < 1.0
    assert (
        HONEY_LABEL not in ev.labels
    )  # the value sits in the part of the body that is kept neither as head nor tail


def test_many_values_cost_little(make_asset: MakeAsset) -> None:
    assets = [make_asset(DeceptionKind.HONEYTOKEN, f"/p{i}", flavor=Flavor.API_KEY) for i in range(300)]
    builder = _builder(*assets)
    value = _api_key(assets[123])
    t0 = time.perf_counter()
    for _ in range(50):
        ev = _event(
            builder,
            headers={"Authorization": f"Bearer {value}", "Cookie": "a=" + "z" * 4000},
            body=b"x" * 4000,
        )
    assert (time.perf_counter() - t0) / 50 < 0.02
    assert ev.labels[HONEY_LABEL] == f"{assets[123].id}:api_key@header:authorization"


def test_case_insensitive_and_unescaped(api: DeceptionAsset) -> None:
    v = _api_key(api)
    ev = _event(
        _builder(api),
        headers={"Authorization": f"Bearer {v.upper()}"},
        query=f"k={v.replace('_', chr(92) + '_')}",
    )
    assert {h.where for h in parse_label(ev.labels[HONEY_LABEL])} == {"header:authorization", "query:k"}
