"""Stateless API-attack detectors (audit #50 b / d / e): one positive and one benign table per detector."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.engine import DetectionEngine
from tokiwa.schemas.events import Event

J = {"content-type": "application/json"}
FORM = {"content-type": "application/x-www-form-urlencoded"}


@pytest.fixture
def det(settings: Settings) -> Callable[[str], Detector]:
    all_ = DetectionEngine(settings).all_detectors()
    return lambda rule_id: all_[rule_id]


async def run(
    detector: Detector,
    settings: Settings,
    make_http_event: Callable[..., Event],
    path: str = "/",
    ctx: DetectionContext | None = None,
    **kw: Any,
) -> list[Any]:
    ev = make_http_event(path, **kw)
    return await detector.process(ev, ctx or DetectionContext(settings))


# --- web.nosql_injection ------------------------------------------------------------------------------------
NOSQL_ATTACKS: list[tuple[str, dict[str, Any], str]] = [
    # (name, request, expected severity)
    (
        "json_ne_password",
        {
            "path": "/api/login",
            "method": "POST",
            "headers": J,
            "body": '{"username":"admin","password":{"$ne":null}}',
        },
        "high",
    ),
    (
        "json_gt_empty",
        {"path": "/api/x", "method": "POST", "headers": J, "body": '{"user":"a","pass":{"$gt":""}}'},
        "high",
    ),
    (
        "json_where",
        {"path": "/api/users", "method": "POST", "headers": J, "body": '{"$where":"sleep(5000)"}'},
        "high",
    ),
    ("query_regex_pass", {"path": "/login", "query": "user=admin&pass[$regex]=.*"}, "high"),
    ("query_encoded", {"path": "/login", "query": "user=admin&pass%5B%24ne%5D=x"}, "high"),
    ("query_nested_cred", {"path": "/x", "query": "user[password][$exists]=true"}, "high"),
    (
        "form_body",
        {"path": "/x", "method": "POST", "headers": FORM, "body": "username[$ne]=a&password[$ne]=b"},
        "high",
    ),
    (
        "json_escaped_key",
        {"path": "/api/login", "method": "POST", "headers": J, "body": '{"password":{"\\u0024ne":1}}'},
        "high",
    ),
    (
        "login_path_username",
        {"path": "/api/login", "method": "POST", "headers": J, "body": '{"username":{"$ne":""}}'},
        "medium",
    ),
    (
        "generic_operator",
        {"path": "/api/items", "method": "POST", "headers": J, "body": '{"age":{"$gt":18}}'},
        "low",
    ),
    (
        "cut_body",
        {
            "path": "/api/login",
            "method": "POST",
            "headers": J,
            "body": '{"password":{"$ne":null},"pad":"' + "a" * 300,
        },
        "high",
    ),
]


@pytest.mark.parametrize("name,req,severity", NOSQL_ATTACKS, ids=[c[0] for c in NOSQL_ATTACKS])
async def test_nosql_detected(
    name: str,
    req: dict[str, Any],
    severity: str,
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    out = await run(det("web.nosql_injection"), settings, make_http_event, **req)
    assert len(out) == 1, name
    assert out[0].severity == severity
    assert out[0].fingerprint.startswith("web.nosql_injection|203.0.113.10|")
    assert out[0].details["matched"].startswith("$")


NOSQL_BENIGN: list[tuple[str, dict[str, Any]]] = [
    (
        "plain_login",
        {"path": "/api/login", "method": "POST", "headers": J, "body": '{"username":"a","password":"$ne"}'},
    ),
    ("dollar_value", {"path": "/p", "query": "price=$5&q=$where"}),
    ("strapi_eq", {"path": "/api/articles", "query": "filters[title][$eq]=hello&sort=title:asc"}),
    ("feathers_limit", {"path": "/messages", "query": "$limit=10&$skip=20&$sort[createdAt]=-1"}),
    (
        "nested_json",
        {"path": "/api/x", "method": "POST", "headers": J, "body": '{"a":{"b":{"c":[1,2,{"d":"e"}]}}}'},
    ),
    ("not_json", {"path": "/api/x", "method": "POST", "body": "text with $ne in prose"}),
]


@pytest.mark.parametrize("name,req", NOSQL_BENIGN, ids=[c[0] for c in NOSQL_BENIGN])
async def test_nosql_benign(
    name: str,
    req: dict[str, Any],
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    assert await run(det("web.nosql_injection"), settings, make_http_event, **req) == [], name


async def test_nosql_generic_severity_is_configurable(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    req: dict[str, Any] = {
        "path": "/api/items",
        "method": "POST",
        "headers": J,
        "body": json.dumps({"age": {"$gt": 18}}),
    }
    settings.detection.web.nosql_generic_severity = "medium"
    [d] = await run(det("web.nosql_injection"), settings, make_http_event, **req)
    assert d.severity == "medium"
    settings.detection.web.nosql_operators = ["$where"]
    assert await run(det("web.nosql_injection"), settings, make_http_event, **req) == []
