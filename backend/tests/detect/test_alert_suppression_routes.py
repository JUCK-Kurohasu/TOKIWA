"""ADR-0012 S3: route-level exceptions (rule + path, no source CIDR), optionally narrowed to a location / parameter.

Admin only, audited, expiry required, rule required, and never for deception / canary trips.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from tokiwa.config import Settings
from tokiwa.db.models.alert_suppression import AlertSuppressionRow
from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.detect import suppress
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

MakeEvent = Callable[..., Event]
PAGE = "/admin/api/pages"


def _cms(make_http_event: MakeEvent, *, ip: str, path: str = PAGE, field: str = "html") -> Event:
    body = json.dumps({field: '<p>x</p><script src="https://cdn.example.com/w.js"></script>'})
    return make_http_event(
        path, method="POST", ip=ip, body=body, headers={"content-type": "application/json"}
    )


async def _ingest(client: httpx.AsyncClient, headers: dict[str, str], *events: Event) -> None:
    r = await client.post(
        "/api/v1/ingest/events", json={"events": [e.model_dump(mode="json") for e in events]}, headers=headers
    )
    assert r.status_code == 200, r.text


async def _alerts(ip: str) -> list[AlertRow]:
    async with session_scope() as s:
        rows = (await s.execute(select(AlertRow).where(AlertRow.source_ip == ip))).scalars().all()
        return sorted(rows, key=lambda r: r.created_at)


@pytest.fixture(autouse=True)
def _no_auto_triage(settings: Settings) -> None:
    settings.triage.auto_triage = False


async def _post(client: httpx.AsyncClient, headers: dict[str, str], body: dict[str, Any]) -> httpx.Response:
    return await client.post("/api/v1/alert-suppressions", json=body, headers=headers)


async def test_route_level_exception_applies_to_any_source_but_only_there(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    ingest_headers: dict[str, str],
    make_http_event: MakeEvent,
) -> None:
    # Without the exception the CMS body raises web.xss.
    await _ingest(client, ingest_headers, _cms(make_http_event, ip="203.0.113.50"))
    assert [a.rule_id for a in await _alerts("203.0.113.50") if a.rule_id == "web.xss"]
    r = await _post(
        client,
        admin_headers,
        {
            "rule_id": "web.xss",
            "path": PAGE,
            "location": "body",
            "param": "html",
            "hours": 8,
            "reason": "CMS",
        },
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["source_cidr"] is None and out["path_key"] == "/admin/api/pages"
    assert out["match"] == {"location": "body", "param": "html"} and out["expires_at"]

    # Another source, same field: recorded at info, quietly.
    await _ingest(client, ingest_headers, _cms(make_http_event, ip="198.51.100.7"))
    xss = [a for a in await _alerts("198.51.100.7") if a.rule_id == "web.xss"]
    assert xss and {a.severity for a in xss} == {"info"} and suppress.ALLOWLISTED_TAG in xss[0].tags
    # Another parameter on the same route, and the same field on another route: a normal alert.
    await _ingest(client, ingest_headers, _cms(make_http_event, ip="198.51.100.8", field="title"))
    await _ingest(client, ingest_headers, _cms(make_http_event, ip="198.51.100.9", path="/api/comments"))
    for ip in ("198.51.100.8", "198.51.100.9"):
        assert [a.severity for a in await _alerts(ip) if a.rule_id == "web.xss"] == ["high"], ip
    async with session_scope() as s:
        row = (await s.execute(select(AlertSuppressionRow))).scalars().one()
        assert row.hits >= 1
        audit = (
            (await s.execute(select(AuditRow).where(AuditRow.action == "alert.suppression.create")))
            .scalars()
            .all()
        )
    assert audit and audit[-1].details["match"] == {"location": "body", "param": "html"}


async def test_creation_rules(client: httpx.AsyncClient, admin_headers: dict[str, str]) -> None:
    ok = {"rule_id": "web.xss", "path": PAGE, "hours": 1}
    assert (await _post(client, admin_headers, ok)).status_code == 200
    assert (
        await _post(client, admin_headers, {**ok, "rule_id": None})
    ).status_code == 422  # no all-rules exception
    assert (
        await _post(client, admin_headers, {**ok, "path": None})
    ).status_code == 422  # no rule-wide exception
    assert (await _post(client, admin_headers, {**ok, "path": "  "})).status_code == 422
    assert (await _post(client, admin_headers, {**ok, "hours": None})).status_code == 422  # expiry required
    assert (
        await _post(client, admin_headers, {**ok, "hours": 10_000})
    ).status_code == 422  # above the maximum
    assert (await _post(client, admin_headers, {**ok, "location": "nowhere"})).status_code == 422
    assert (await _post(client, admin_headers, {**ok, "path": "no-slash"})).status_code == 422
    for rule in ("deception.trip", "deception.anything", "ai_canary_followed"):
        r = await _post(client, admin_headers, {**ok, "rule_id": rule})
        assert r.status_code == 422 and "deception" in r.json()["detail"], rule
    fp = await _post(client, admin_headers, {"kind": "false_positive", "rule_id": "web.xss", "param": "q"})
    assert fp.status_code == 422  # location / param narrow allowlists only


async def test_route_level_exception_needs_admin(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    r = await client.post(
        "/api/v1/users",
        json={"username": "ana", "password": "correct-horse-battery", "role": "analyst"},
        headers=admin_headers,
    )
    assert r.status_code == 201
    login = await client.post(
        "/api/v1/auth/login", json={"username": "ana", "password": "correct-horse-battery"}
    )
    analyst = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert (await _post(client, analyst, {"rule_id": "web.xss", "path": PAGE, "hours": 1})).status_code == 403


def _draft(**kw: Any) -> AlertDraft:
    base: dict[str, Any] = {
        "rule_id": "web.xss",
        "title": "t",
        "severity": Severity.HIGH,
        "category": AlertCategory.EXPLOIT_ATTEMPT,
        "source_ip": "203.0.113.10",
        "entities": {"path": PAGE},
        "details": {"signatures": ["xss.script_tag"], "location": "body", "param": "html"},
    }
    base.update(kw)
    return AlertDraft(**base)


def _row(**kw: Any) -> AlertSuppressionRow:
    base: dict[str, Any] = {
        "kind": "allowlist",
        "mode": "downgrade",
        "rule_id": "web.xss",
        "path_key": "/admin/api/pages",
        "source_cidr": None,
        "match": {"location": "body", "param": "html"},
    }
    base.update(kw)
    return AlertSuppressionRow(**base)


def test_matching_is_exact_on_rule_route_location_param() -> None:
    row = _row()
    assert suppress.row_matches(row, _draft())
    assert not suppress.row_matches(row, _draft(rule_id="web.sqli"))
    assert not suppress.row_matches(row, _draft(entities={"path": "/other"}))
    assert not suppress.row_matches(row, _draft(details={"location": "query", "param": "html"}))
    assert not suppress.row_matches(row, _draft(details={"location": "body", "param": "title"}))
    assert not suppress.row_matches(row, _draft(details={}))  # the alert does not say where: not excepted
    assert suppress.row_matches(_row(match={}), _draft(details={}))  # route-wide for that rule


def test_every_listed_hit_must_lie_inside_the_exception() -> None:
    inside = {"location": "body", "param": "html"}
    outside = {"location": "body", "param": "title"}
    d = _draft(details={**inside, "matches": [inside, outside]})
    assert not suppress.row_matches(_row(), d)  # a second payload in another field still raises the alert
    assert suppress.row_matches(_row(), _draft(details={**inside, "matches": [inside]}))


def test_source_agnostic_exception_never_covers_deception() -> None:
    row = _row(rule_id=None, match={})
    assert suppress.row_matches(row, _draft(rule_id="web.xss"))
    assert not suppress.row_matches(row, _draft(rule_id="deception.trip"))
    assert not suppress.row_matches(row, _draft(tags=["deception", "ai_canary"]))
    assert not suppress.row_matches(row, _draft(entities={"path": PAGE, "deception_kind": "ai_canary"}))
    # A source-bound allowlist (declared scanner) keeps its earlier reach.
    scanner = _row(rule_id=None, match={}, source_cidr="10.20.0.70/32")
    assert suppress.row_matches(scanner, _draft(rule_id="deception.trip", source_ip="10.20.0.70"))
