"""JWT header classes (audit #50 c): payload_shapes decoding, web.jwt_header, and the web.masked_payload label."""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from api_helpers import J, run

from tokiwa import payload_shapes
from tokiwa.cli import _create_token
from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.llm.redact import redact_text
from tokiwa.schemas.events import Event


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def jwt(header: dict[str, Any], payload: str = '{"sub":"1"}', sig: str = "") -> str:
    return f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(payload.encode())}.{sig}"


ALG_NONE = jwt({"alg": "none", "typ": "JWT"})
BENIGN = jwt({"alg": "HS256", "typ": "JWT"}, sig="c2ln")


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ({"alg": "none"}, {"jwt_alg_none"}),
        ({"alg": "NoNe"}, {"jwt_alg_none"}),
        ({"alg": "HS256", "kid": "../../../dev/null"}, {"jwt_kid_path"}),
        ({"alg": "HS256", "kid": "/etc/passwd"}, {"jwt_kid_path"}),
        ({"alg": "HS256", "kid": "%2e%2e%2f%2e%2e%2fdev%2fnull"}, {"jwt_kid_path"}),
        ({"alg": "HS256", "kid": "x' UNION SELECT 'k'--"}, {"jwt_kid_injection"}),
        ({"alg": "HS256", "kid": "k; cat /etc/passwd"}, {"jwt_kid_injection", "jwt_kid_path"}),
        ({"alg": "RS256", "jku": "https://evil.example/jwks.json"}, {"jwt_key_url"}),
        ({"alg": "RS256", "x5u": "//evil.example/c.pem"}, {"jwt_key_url"}),
        ({"alg": "RS256", "jwk": {"kty": "RSA", "n": "AQAB", "e": "AQAB"}}, {"jwt_embedded_key"}),
    ],
)
def test_hostile_headers_are_classified(header: dict[str, Any], expected: set[str]) -> None:
    assert payload_shapes.jwt_classes("Bearer " + jwt(header)) == expected
    assert payload_shapes.classify_all("token=" + jwt(header)) >= expected


@pytest.mark.parametrize(
    "header",
    [
        {"alg": "HS256", "typ": "JWT"},
        {"alg": "RS256", "kid": "2024-10-key-1"},
        {"alg": "RS256", "kid": "3f2b6c1e-9d3a-4a58-9a77-0c1f6d2f8a11"},
        {"alg": "RS256", "kid": "https://idp.example/keys/1"},  # URL-shaped, not a path, not an injection
        {"alg": "RS256", "kid": "a.b-c_d=e"},
        {"alg": "ES256", "typ": "dpop+jwt", "jwk": {"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}},
        {"alg": "RS256", "jku": "jwks-key-1"},  # not a URL
        {"alg": "RS256", "x5c": ["MIIB"]},
    ],
)
def test_benign_headers_are_not_classified(header: dict[str, Any]) -> None:
    assert payload_shapes.jwt_classes(jwt(header)) == set()


def test_only_the_header_is_decoded() -> None:
    """A hostile-looking payload or signature changes nothing; classes never carry token text."""
    hostile_payload = '{"alg":"none","kid":"../../x","jku":"https://evil.example/"}'
    assert payload_shapes.jwt_classes(jwt({"alg": "HS256"}, payload=hostile_payload, sig="c2ln")) == set()
    assert payload_shapes.jwt_classes(ALG_NONE) == {"jwt_alg_none"}


def test_non_json_and_garbage_candidates_are_ignored() -> None:
    for text in (
        "eyJhbGciOiJub25lIn0",  # no dot: not a JWS
        "eyJ!!!.x.y",
        "eyJhbGciOiJub25lIn0x.x.y",  # undecodable
        "ey" + "A" * 3000 + ".x.y",  # over the cap
        b64u(b"[1,2,3]") + ".x.y",
    ):
        assert payload_shapes.jwt_classes(text) == set(), text
    # a pretty-printed header ('{' + newline) starts with "ew"
    pretty = b64u(b'{\n  "alg": "none"\n}') + ".e30."
    assert pretty.startswith("ew")
    assert payload_shapes.jwt_classes(pretty) == {"jwt_alg_none"}


def test_scan_is_linear_on_adversarial_input() -> None:
    nasty = [
        "ey" * 30000,
        ("eyJ" + "a" * 40 + ".") * 5000,
        "ey" + "-" * 60000,
        "e" * 60000,
        ".".join(["eyJhbGciOiJub25lIn0"] * 5000),
    ]
    start = time.perf_counter()
    for text in nasty:
        payload_shapes.classify_all(text)
    assert time.perf_counter() - start < 1.0


def test_classify_is_unchanged_so_redaction_still_masks_tokens(settings: Settings) -> None:
    """The jwt classes must never make llm.redact think "this is an attack, leave it visible"."""
    assert payload_shapes.classify(ALG_NONE) == set()
    assert payload_shapes.classify("token=" + ALG_NONE) == set()
    assert "[REDACTED:secret]" in (redact_text("token=" + ALG_NONE, settings.llm.redaction) or "")
    hostile = jwt({"alg": "RS256", "jku": "https://x.example/k"})
    assert "[REDACTED:secret]" in (redact_text("access_token=" + hostile, settings.llm.redaction) or "")


def test_labels_round_trip_and_hidden_classes() -> None:
    label = payload_shapes.format_label({"header:authorization": {"jwt_alg_none"}, "query": {"jwt_kid_path"}})
    assert label == "jwt_alg_none@header:authorization,jwt_kid_path@query"
    assert payload_shapes.parse_label(label) == [
        ("jwt_alg_none", "header:authorization"),
        ("jwt_kid_path", "query"),
    ]
    # visible in what the server sees: not "hidden"
    assert payload_shapes.hidden_classes("Bearer " + ALG_NONE, "Bearer " + ALG_NONE) == set()
    assert payload_shapes.hidden_classes("Bearer " + ALG_NONE, "[REDACTED:authorization]") == {"jwt_alg_none"}
    assert payload_shapes.hidden_classes("Bearer " + BENIGN, "[REDACTED:authorization]") == set()


# --- web.jwt_header ----------------------------------------------------------------------------------------------


def _dump(draft: Any) -> str:
    return json.dumps(draft.model_dump(mode="json"), default=str)


async def test_alg_none_in_authorization_header_is_high(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    [d] = await run(
        det("web.jwt_header"),
        settings,
        make_http_event,
        "/api/me",
        headers={"authorization": "Bearer " + ALG_NONE},
    )
    assert d.severity == "high"
    assert d.details["classes"] == ["jwt_alg_none"]
    assert ALG_NONE.split(".")[0] not in _dump(d)


async def test_alg_none_token_in_a_query_parameter_is_seen(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    [d] = await run(det("web.jwt_header"), settings, make_http_event, "/cb", query="x=" + ALG_NONE)
    assert d.severity == "high"
    assert ALG_NONE.split(".")[0] not in _dump(d)


async def test_jku_alone_is_medium_and_kid_path_is_high(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    [d] = await run(
        det("web.jwt_header"),
        settings,
        make_http_event,
        headers={"authorization": "Bearer " + jwt({"alg": "RS256", "jku": "https://evil.example/j.json"})},
    )
    assert d.severity == "medium"
    [d] = await run(
        det("web.jwt_header"),
        settings,
        make_http_event,
        headers={"authorization": "Bearer " + jwt({"alg": "HS256", "kid": "../../../../dev/null"})},
    )
    assert d.severity == "high"


@pytest.mark.parametrize(
    "header",
    [
        {"alg": "HS256", "typ": "JWT"},
        {"alg": "RS256", "kid": "3f2b6c1e-9d3a-4a58-9a77-0c1f6d2f8a11"},
        {"alg": "ES256", "typ": "dpop+jwt", "jwk": {"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}},
    ],
)
async def test_benign_tokens_raise_nothing(
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
    header: dict[str, Any],
) -> None:
    token = jwt(header, sig="c2lnbmF0dXJl")
    out = await run(
        det("web.jwt_header"),
        settings,
        make_http_event,
        "/api/me",
        headers={"authorization": "Bearer " + token, "dpop": token},
        query="t=" + token,
    )
    assert out == []
    out = await run(
        det("web.jwt_header"),
        settings,
        make_http_event,
        "/api/me",
        method="POST",
        headers=J,
        body=json.dumps({"id_token": token}),
    )
    assert out == []


# --- web.masked_payload carries the Gate's label ------------------------------------------------------------------


def _gate_event(label: str) -> dict[str, Any]:
    return {
        "kind": "http",
        "dataset": "gate.http",
        "source": {"ip": "203.0.113.71"},
        "http": {
            "method": "GET",
            "path": "/api/me",
            "status": 200,
            "headers": {"authorization": "[REDACTED:authorization]"},
        },
        "labels": {"gate.hidden_signals": label},
    }


async def _alerts() -> list[Any]:
    from sqlalchemy import select

    from tokiwa.db.models.detection import AlertRow
    from tokiwa.db.session import session_scope

    async with session_scope() as s:
        return list(
            (await s.execute(select(AlertRow).where(AlertRow.rule_id == "web.masked_payload"))).scalars()
        )


async def test_gate_jwt_label_raises_medium_from_a_gate_scoped_sender(
    client: httpx.AsyncClient, ingest_headers: dict[str, str]
) -> None:
    r = await client.post(
        "/api/v1/ingest/events",
        json={"events": [_gate_event("jwt_alg_none@header:authorization")]},
        headers=ingest_headers,
    )
    assert r.status_code == 200, r.text
    (alert,) = await _alerts()
    assert alert.severity == "medium"
    assert "jwt" in alert.tags and "jwt_alg_none" in alert.tags
    assert alert.details["hidden_signals"] == ["jwt_alg_none@header:authorization"]


@pytest.mark.usefixtures("admin_headers")
async def test_ingest_only_token_cannot_forge_a_jwt_label(client: httpx.AsyncClient) -> None:
    token = await _create_token("not-a-gate-jwt", ["ingest"])
    r = await client.post(
        "/api/v1/ingest/events",
        json={"events": [_gate_event("jwt_alg_none@header:authorization")]},
        headers={"X-Tokiwa-Token": token},
    )
    assert r.status_code == 200
    assert await _alerts() == []
