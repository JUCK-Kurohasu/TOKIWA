"""web.mass_assignment (audit #50 b): low alone, raised by another API attack sign."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from api_helpers import FORM, J, run

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.detect.context import DetectionContext
from tokiwa.schemas.events import Event
from tokiwa.util import utcnow

ESC = {
    "path": "/api/users/me",
    "method": "PATCH",
    "headers": J,
    "body": '{"name":"x","role":"admin","isAdmin":true}',
}


async def test_privileged_fields_are_low_by_default(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    [d] = await run(det("web.mass_assignment"), settings, make_http_event, **ESC)
    assert d.severity == "low"
    assert d.details["fields"] == ["isadmin", "role"]
    assert d.details["raised_by"] is None
    assert d.fingerprint.startswith("web.mass_assignment|203.0.113.10|")
    assert "admin" not in d.details["matched"].replace("isadmin", "")  # field names only, never the values


@pytest.mark.parametrize(
    "req",
    [
        {"path": "/api/u", "method": "PUT", "headers": J, "body": '{"user":{"profile":{"is_admin":true}}}'},
        {"path": "/api/u", "method": "POST", "headers": FORM, "body": "name=x&user[role]=admin"},
        {"path": "/api/u", "method": "POST", "headers": J, "body": '{"Permissions":["*"]}'},
        {"path": "/register", "method": "POST", "query": "role=admin"},
    ],
    ids=["nested_is_admin", "form_bracket", "case_insensitive", "query_on_write"],
)
async def test_other_shapes(
    req: dict[str, Any],
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    assert len(await run(det("web.mass_assignment"), settings, make_http_event, **req)) == 1


@pytest.mark.parametrize(
    "req",
    [
        {"path": "/api/u", "method": "GET", "query": "role=admin"},  # a filter, not a write
        {"path": "/api/u", "method": "POST", "headers": J, "body": '{"name":"x","email":"a@b.example"}'},
        {"path": "/api/u", "method": "POST", "headers": J, "body": '{"note":"role admin isAdmin"}'},  # values
        {"path": "/api/u", "method": "POST", "headers": J, "body": '{"parole":1,"rolex":2}'},
    ],
    ids=["get_filter", "no_field", "values_only", "lookalike"],
)
async def test_quiet(
    req: dict[str, Any],
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    assert await run(det("web.mass_assignment"), settings, make_http_event, **req) == []


async def test_raised_by_a_sign_in_the_same_request(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    body = '{"role":"admin","$where":"1"}'
    [d] = await run(
        det("web.mass_assignment"),
        settings,
        make_http_event,
        path="/api/u",
        method="POST",
        headers=J,
        body=body,
    )
    assert d.severity == "medium" and d.details["raised_by"] == "nosql_operator"
    [p] = await run(
        det("web.mass_assignment"),
        settings,
        make_http_event,
        path="/api/u",
        method="POST",
        headers=J,
        body='{"__proto__":{"x":1},"isAdmin":true}',
    )
    assert p.severity == "medium" and p.details["raised_by"] == "proto_pollution"


async def test_raised_by_a_recent_sign_of_the_same_actor_only(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    ctx = DetectionContext(settings)
    t0 = utcnow()
    nosql = {"path": "/api/login", "method": "POST", "headers": J, "body": '{"password":{"$ne":null}}'}
    assert await run(det("web.nosql_injection"), settings, make_http_event, ctx=ctx, ts=t0, **nosql)
    # another source: nothing recorded for it
    [other] = await run(
        det("web.mass_assignment"), settings, make_http_event, ctx=ctx, ip="198.51.100.9", ts=t0, **ESC
    )
    assert other.severity == "low"
    [soon] = await run(
        det("web.mass_assignment"), settings, make_http_event, ctx=ctx, ts=t0 + timedelta(seconds=30), **ESC
    )
    assert soon.severity == "medium" and soon.details["raised_by"] == "recent_api_attack_sign"
    [late] = await run(
        det("web.mass_assignment"), settings, make_http_event, ctx=ctx, ts=t0 + timedelta(hours=1), **ESC
    )
    assert late.severity == "low"


async def test_fields_and_severity_are_configurable(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    settings.detection.web.mass_assignment_severity = "medium"
    [d] = await run(det("web.mass_assignment"), settings, make_http_event, **ESC)
    assert d.severity == "medium"
    settings.detection.web.mass_assignment_fields = ["is_admin"]
    [d2] = await run(det("web.mass_assignment"), settings, make_http_event, **ESC)
    assert d2.details["fields"] == ["isadmin"]
    settings.detection.web.mass_assignment_fields = []
    assert await run(det("web.mass_assignment"), settings, make_http_event, **ESC) == []
