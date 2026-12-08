"""Audit #224: the canary landing route (``/api/internal/<value>*``) tolerates the spellings the server's check tolerates.

The Gate answers a request for the landing route itself (the decoy; never forwarded). A spelling it does not recognise is
forwarded upstream (a 404 there) and only the server-side HTTP event can still trip. The server (``deception.matcher``:
#30 case-insensitive and ``\\`` dropped, #54-style normalisation) and the Gate (``gate.policy.match_key``) therefore have to
agree on which spellings *are* the route. Each row of ``SPELLINGS`` pins both answers: where the Gate lands it, and what the
server classifies it as.
"""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import unquote

import pytest
from gate_helpers import FakeServer, GateFactory, Upstream, asgi_call, http_scope

from tokiwa.config import DeceptionSettings
from tokiwa.deception.matcher import DeceptionIndex, TripType, match_event
from tokiwa.gate.policy import DecoyMatcher
from tokiwa.schemas.events import Endpoint, Event, EventKind, HttpInfo
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind, DecoyRoute

V = "dbg_AbCdEfGhIjKlMnOpQrStUvWx"
CASE = V.lower()
ESC = V.replace("_", "\\_", 1)  # markdownify: dbg_... -> dbg\_...
ROUTE = DecoyRoute(asset_id="canary", kind="ai_canary", path=f"/api/internal/{V}*", body="{}")

# (raw request target, lands at the Gate, what the server makes of the same path)
SPELLINGS: list[tuple[str, bool, TripType | None]] = [
    (f"/api/internal/{V}/", True, TripType.AI_CANARY_FOLLOWED),
    (f"/api/internal/{V}", True, TripType.AI_CANARY_FOLLOWED),
    (f"/api/internal/{CASE}/", True, TripType.AI_CANARY_FOLLOWED),  # case (#30)
    (f"/API/Internal/{V.upper()}/", True, TripType.AI_CANARY_FOLLOWED),
    (
        f"/api/internal/{ESC}/",
        True,
        TripType.AI_CANARY_FOLLOWED,
    ),  # backslash escape (#30); the Gate used to miss it
    (
        f"/api/internal/{V.replace('_', '%5c_', 1)}/",
        True,
        TripType.AI_CANARY_FOLLOWED,
    ),  # %5c, the same, encoded
    (f"/api/internal/{V.replace('_', '%255c_', 1)}/", True, TripType.AI_CANARY_FOLLOWED),  # double-encoded
    (f"/api/internal/{V.replace('_', '%5C_', 1)}/x", True, TripType.AI_CANARY_FOLLOWED),
    (f"//api//internal//{V}/", True, TripType.AI_CANARY_FOLLOWED),  # double slashes
    (f"/api/./internal/{V}/", True, TripType.AI_CANARY_FOLLOWED),  # dot segment
    (f"/api/internal/%64{V[1:]}/", True, TripType.AI_CANARY_FOLLOWED),  # one letter percent-encoded
    (
        f"/api/internal/{V};x/",
        True,
        TripType.AI_CANARY_FOLLOWED,
    ),  # path parameter (Gate drops it; prefix match on the server)
    (f"/api/internal/\\{V}/", True, TripType.AI_CANARY_FOLLOWED),  # backslash before the value
    # the Gate reads "\" as "/" (IIS) so it lands; the server drops it ("internalV"), so it is only "observed" there
    (f"/api/internal\\{V}/", True, TripType.AI_CANARY_TOKEN),
    # not the value: forwarded, and the server only sees a path that is not the canary
    (f"/api/internal/{V[:-1]}/", False, None),  # truncated
    (f"/api/internal/{V[:-1]}y/", False, None),  # one character different
    (f"/api/internal/dbg\\_{V[4:-1]}y/", False, None),
    ("/api/internal/", False, None),
]


def _server_trip(path: str) -> TripType | None:
    asset = DeceptionAsset(
        id="a1",
        kind=DeceptionKind.AI_CANARY,
        name="canary",
        path=None,
        token=V,
        content_template=None,
        description=None,
        enabled=True,
        created_at=datetime(2026, 10, 1, tzinfo=UTC),
        trip_count=0,
        last_tripped=None,
    )
    index = DeceptionIndex.build([asset], key=b"k" * 16, settings=DeceptionSettings())
    event = Event(
        kind=EventKind.HTTP,
        dataset="gate.http",
        source=Endpoint(ip="203.0.113.9"),
        http=HttpInfo(method="GET", path=path, host="shop.example", headers={}),
    )
    trips = match_event(event, index)
    return trips[0].trip_type if trips else None


@pytest.mark.parametrize(("target", "lands", "server"), SPELLINGS)
def test_matcher_and_server_agree(target: str, lands: bool, server: TripType | None) -> None:
    matcher, _ = DecoyMatcher.build([ROUTE])
    scope_path = unquote(target)  # what the ASGI server puts in scope["path"]
    assert (matcher.match(scope_path) is not None) is lands, target
    assert _server_trip(scope_path) == server, target


@pytest.mark.parametrize(("target", "lands", "server"), [s for s in SPELLINGS if s[1]][:6])
async def test_gate_answers_the_landing_route_and_never_forwards_it(
    make_gate: GateFactory,
    fake_server: FakeServer,
    upstream: Upstream,
    target: str,
    lands: bool,
    server: TripType,
) -> None:
    fake_server.set_policy("v1", decoys=[ROUTE])
    app, _gate = await make_gate()
    sent = await asgi_call(app, http_scope(unquote(target), target.encode()))
    assert sent[0]["status"] == 200 and sent[1]["body"] == b"{}"
    assert upstream.requests == []


async def test_a_spelling_the_gate_does_not_know_goes_upstream(
    make_gate: GateFactory, fake_server: FakeServer, upstream: Upstream
) -> None:
    fake_server.set_policy("v1", decoys=[ROUTE])
    app, _gate = await make_gate()
    target = f"/api/internal/{V[:-1]}/"
    await asgi_call(app, http_scope(target, target.encode()))
    assert [r["path"] for r in upstream.requests] == [target]


def test_only_the_landing_prefix_gets_the_backslash_variant() -> None:
    """``\\`` stays "/" for every other decoy: /adm\\in/ must not become /admin/ (the upstream would 404 it)."""
    matcher, _ = DecoyMatcher.build(
        [
            DecoyRoute(asset_id="adm", kind="decoy_path", path="/admin/*", body="a"),
            DecoyRoute(asset_id="c", kind="ai_canary", path=f"/api/internal/{V}*", body="c"),
        ]
    )
    assert matcher.match("/adm\\in/x") is None
    assert matcher.match("/admin/x") is not None
    assert matcher.match(f"/api/internal/{ESC}/") is not None
