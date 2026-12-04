"""web.proto_pollution (audit #50 b): positive and benign tables."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from api_helpers import FORM, J, run

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.schemas.events import Event

PROTO_ATTACKS: list[tuple[str, dict[str, Any], str]] = [
    (
        "json_proto",
        {"path": "/api/profile", "method": "POST", "headers": J, "body": '{"__proto__":{"isAdmin":true}}'},
        "high",
    ),
    (
        "json_proto_nested",
        {"path": "/api/x", "method": "PUT", "headers": J, "body": '{"a":{"b":{"__proto__":{"x":1}}}}'},
        "high",
    ),
    ("query_proto_bracket", {"path": "/api", "query": "__proto__[polluted]=1"}, "high"),
    ("query_proto_encoded", {"path": "/api", "query": "a=1&__proto__%5Bx%5D=y"}, "high"),
    ("query_constructor_bracket", {"path": "/api", "query": "constructor[prototype][isAdmin]=1"}, "high"),
    ("query_constructor_dot", {"path": "/api", "query": "constructor.prototype.isAdmin=1"}, "high"),
    (
        "json_constructor_prototype",
        {
            "path": "/api/x",
            "method": "POST",
            "headers": J,
            "body": '{"constructor":{"prototype":{"isAdmin":true}}}',
        },
        "medium",
    ),
    (
        "form_proto",
        {"path": "/x", "method": "POST", "headers": FORM, "body": "__proto__[admin]=true"},
        "high",
    ),
]


@pytest.mark.parametrize("name,req,severity", PROTO_ATTACKS, ids=[c[0] for c in PROTO_ATTACKS])
async def test_proto_pollution_detected(
    name: str,
    req: dict[str, Any],
    severity: str,
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    out = await run(det("web.proto_pollution"), settings, make_http_event, **req)
    assert len(out) == 1, name
    assert out[0].severity == severity
    assert out[0].fingerprint.startswith("web.proto_pollution|203.0.113.10|")


PROTO_BENIGN: list[tuple[str, dict[str, Any]]] = [
    (
        "constructor_value",
        {"path": "/api/x", "method": "POST", "headers": J, "body": '{"kind":"constructor"}'},
    ),
    (
        "constructor_only_key",
        {"path": "/api/x", "method": "POST", "headers": J, "body": '{"constructor":"Acme"}'},
    ),
    ("prototype_param", {"path": "/p", "query": "prototype=v2&constructor=x"}),
    (
        "proto_in_text",
        {"path": "/api/x", "method": "POST", "headers": J, "body": '{"text":"the __proto__ property"}'},
    ),
    ("normal_nested", {"path": "/api/x", "query": "filter[name]=a&page[size]=10"}),
]


@pytest.mark.parametrize("name,req", PROTO_BENIGN, ids=[c[0] for c in PROTO_BENIGN])
async def test_proto_pollution_benign(
    name: str,
    req: dict[str, Any],
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    assert await run(det("web.proto_pollution"), settings, make_http_event, **req) == [], name
