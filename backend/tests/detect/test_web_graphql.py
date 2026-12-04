"""web.graphql_abuse (audit #50 d): array batching and alias flooding."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from api_helpers import J, run

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.schemas.events import Event

PATH = "/graphql"


def batch(n: int, q: str = 'mutation{login(u:"admin",p:"p%d"){t}}') -> str:
    return json.dumps([{"query": q % i if "%d" in q else q} for i in range(n)])


def aliases(n: int, field: str = "login", args: str = '(u:"admin",p:"p%d")') -> str:
    sel = " ".join(f"a{i}:{field}{args % i if '%d' in args else args}{{t}}" for i in range(n))
    return json.dumps({"query": "mutation{" + sel + "}"})


ATTACKS: list[tuple[str, dict[str, Any], str, str]] = [
    # (name, request, severity, signature)
    ("batch_50_login", {"body": batch(50)}, "high", "graphql.batch"),
    ("alias_50_login", {"body": aliases(50)}, "high", "graphql.aliases"),
    (
        "batch_30_search",
        {"body": batch(30, "query{products(first:5){name}}")},
        "medium",
        "graphql.batch",
    ),
    (
        "alias_20_user",
        {"body": aliases(20, "user", "(id:%d)")},
        "medium",
        "graphql.aliases",
    ),
    (
        "batch_on_other_path",
        {"path": "/api/v1/query", "body": batch(40, "{me{id}}")},
        "medium",
        "graphql.batch",
    ),
    (
        "application_graphql_body",
        {
            "headers": {"content-type": "application/graphql"},
            "body": "mutation{" + " ".join(f'a{i}:login(u:"a",p:"{i}"){{t}}' for i in range(40)) + "}",
        },
        "high",
        "graphql.aliases",
    ),
    (
        "alias_get_query",
        {
            "method": "GET",
            "query": "query="
            + "".join(f"a{i}:login(p:{i}){{t}}" for i in range(30)).join(("mutation{", "}")),
        },
        "high",
        "graphql.aliases",
    ),
]


@pytest.mark.parametrize("name,req,severity,signature", ATTACKS, ids=[c[0] for c in ATTACKS])
async def test_graphql_abuse_detected(
    name: str,
    req: dict[str, Any],
    severity: str,
    signature: str,
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    kw: dict[str, Any] = {"path": PATH, "method": "POST", "headers": J, **req}
    out = await run(det("web.graphql_abuse"), settings, make_http_event, **kw)
    assert len(out) == 1, name
    assert out[0].severity == severity
    assert signature in out[0].details["signatures"]
    assert out[0].fingerprint.startswith("web.graphql_abuse|203.0.113.10|")


async def test_cut_batch_is_counted_from_the_text_that_is_left(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    full = batch(80)
    body = full[:4096]  # the Gate's default capture limit: no longer valid JSON
    [d] = await run(
        det("web.graphql_abuse"),
        settings,
        make_http_event,
        path=PATH,
        method="POST",
        headers=J,
        body=body,
        # request_body_size larger than the captured body = cut by the sensor
    )
    assert d.details["body_truncated"] is True
    assert d.details["batch_size"] > 20
    assert d.severity == "high"


async def test_cut_alias_flood_is_counted(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    body = aliases(100)[:3000]
    [d] = await run(
        det("web.graphql_abuse"), settings, make_http_event, path=PATH, method="POST", headers=J, body=body
    )
    assert d.details["max_same_field_aliases"] > 15


BENIGN: list[tuple[str, dict[str, Any]]] = [
    (
        "single_query",
        {"body": json.dumps({"query": "query($id: ID!){user(id:$id){id name}}", "variables": {"id": 1}})},
    ),
    ("apollo_batch_10", {"body": batch(10, "query{me{id}}")}),
    ("batch_at_limit", {"body": batch(20, "query{me{id}}")}),
    ("few_aliases", {"body": aliases(5, "user", "(id:%d)")}),
    (
        "many_different_aliases",
        {
            "body": json.dumps(
                {"query": "{" + " ".join(f"f{i}:field{i}(x:1){{id}}" for i in range(30)) + "}"},
            )
        },
    ),
    (
        "variables_and_enum_arguments",
        {
            "body": json.dumps(
                {
                    "query": "query($a: Int, $b: String){items(first:$a, orderBy: NAME, sort: ASC, after:$b){id}}",
                }
            )
        },
    ),
    (
        "not_graphql_json_array",
        {"path": "/api/items", "body": json.dumps([{"name": f"n{i}"} for i in range(100)])},
    ),
    ("not_graphql_object_list", {"path": "/api/ids", "body": json.dumps([{"id": i} for i in range(100)])}),
    ("get_without_query", {"method": "GET"}),
]


@pytest.mark.parametrize("name,req", BENIGN, ids=[c[0] for c in BENIGN])
async def test_graphql_benign(
    name: str,
    req: dict[str, Any],
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    kw: dict[str, Any] = {"path": PATH, "method": "POST", "headers": J, **req}
    assert await run(det("web.graphql_abuse"), settings, make_http_event, **kw) == [], name


async def test_thresholds_are_configurable(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    settings.detection.web.graphql_max_batch = 5
    out = await run(
        det("web.graphql_abuse"),
        settings,
        make_http_event,
        path=PATH,
        method="POST",
        headers=J,
        body=batch(10, "query{me{id}}"),
    )
    assert len(out) == 1
