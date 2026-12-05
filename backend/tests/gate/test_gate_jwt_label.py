"""ADR-0007 C + audit #50 c: the Gate labels a hostile JWT *header* it masked (class only, never the token)."""

from __future__ import annotations

import base64
import json
from typing import Any

from gate_helpers import FakeServer, GateFactory, client_for, events_of

from tokiwa import payload_shapes

LABEL = payload_shapes.HIDDEN_SIGNALS_LABEL


def _enc(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _jwt(header: dict[str, object], sig: str = "") -> str:
    return f"{_enc(json.dumps(header).encode())}.{_enc(b'{}')}.{sig}"


async def _event(
    make_gate: GateFactory, fake_server: FakeServer, headers: dict[str, str], url: str = "/api/me"
) -> dict[str, Any]:
    app, gate = await make_gate()
    async with client_for(app) as c:
        await c.request(method="GET", url=url, headers=headers)
    (event,) = await events_of(gate, fake_server)
    return event


async def test_alg_none_bearer_is_labelled_and_never_shipped(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    token = _jwt({"alg": "none", "typ": "JWT"})
    event = await _event(make_gate, fake_server, {"Authorization": "Bearer " + token})
    assert payload_shapes.parse_label(event["labels"][LABEL]) == [("jwt_alg_none", "header:authorization")]
    assert token.split(".")[0] not in json.dumps(event)
    assert event["http"]["headers"]["authorization"].startswith("[REDACTED")


async def test_signed_token_with_a_normal_header_is_not_labelled(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    token = _jwt({"alg": "RS256", "typ": "JWT", "kid": "2024-key-1"}, sig="c2lnbmF0dXJl")
    event = await _event(make_gate, fake_server, {"Authorization": "Bearer " + token})
    assert LABEL not in event["labels"]


async def test_kid_path_in_a_masked_query_token_is_labelled(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    token = _jwt({"alg": "HS256", "kid": "../../../dev/null"}, sig="c2ln")
    event = await _event(make_gate, fake_server, {}, url="/api/me?access_token=" + token)
    assert ("jwt_kid_path", "query") in payload_shapes.parse_label(event["labels"][LABEL])
    assert token.split(".")[0] not in json.dumps(event)
