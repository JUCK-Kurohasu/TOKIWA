"""The self-monitoring API surface: readiness checks, ``/api/v1/metrics`` (``metrics`` scope), heartbeat, the reserved
dataset prefix, ``last_used`` for a rate-limited sender (audit #79)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from tokiwa import runtime
from tokiwa.config import reset_settings_cache
from tokiwa.db.models.core import ApiTokenRow
from tokiwa.db.session import session_scope
from tokiwa.llm.audit_ledger import BudgetStatus
from tokiwa.selfmon import counters, metrics
from tokiwa.util import utcnow

from .conftest import make_token

METRICS = "/api/v1/metrics"
BATCH = "/api/v1/ingest/events"
HEARTBEAT = "/api/v1/ingest/heartbeat"


def _event(i: int = 0, dataset: str = "nginx.access", **extra: Any) -> dict[str, Any]:
    return {"id": f"selfmon-{i}", "kind": "custom", "dataset": dataset, "message": "x", **extra}


async def _last_used(token_id: str) -> Any:
    async with session_scope() as s:
        return (await s.execute(select(ApiTokenRow.last_used).where(ApiTokenRow.id == token_id))).scalar_one()


def test_the_job_is_registered_by_the_api_modules_not_by_service_packages() -> None:
    import tokiwa.api.routes.metrics  # noqa: F401  (what create_app imports)

    assert "selfmon.check" in runtime.jobs()
    assert "tokiwa.selfmon" not in runtime.SERVICE_PACKAGES


# ---------------------------------------------------------------------------------------------- readiness
async def test_ready_has_the_new_checks_and_only_the_budget_can_degrade(
    client: httpx.AsyncClient, admin_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    await make_token("quiet-agent", minutes_ago=30)
    body = (await client.get("/api/v1/health/ready", headers=admin_headers)).json()
    checks = body["checks"]
    assert {"database_write", "storage", "ingest", "llm_budget", "triage_backlog", "sensors_silent"} <= set(
        checks
    )
    assert checks["sensors_silent"] == {"status": "ok", "count": 1, "silence_minutes": 15.0}
    assert checks["triage_backlog"]["status"] == "ok" and checks["llm_budget"]["enforced"] is False
    assert body["status"] == "ok"  # a silent sensor does not make the server "not ready"
    assert (await client.get("/api/v1/health/ready?strict=true", headers=admin_headers)).status_code == 200

    async def spent() -> BudgetStatus:
        return BudgetStatus(
            budget_usd=5.0,
            spent_usd=5.5,
            db_spent_usd=5.5,
            unwritten_usd=0.0,
            ratio=1.1,
            enforced=True,
            exceeded=True,
        )

    monkeypatch.setattr("tokiwa.llm.gateway.budget_status", spent)
    strict = await client.get("/api/v1/health/ready?strict=true", headers=admin_headers)
    assert strict.status_code == 503 and strict.json()["checks"]["llm_budget"]["status"] == "degraded"
    assert strict.json()["checks"]["llm_budget"]["ratio"] == 1.1


async def test_the_unauthenticated_health_probe_is_unchanged(client: httpx.AsyncClient) -> None:
    r = await client.get("/api/v1/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


# ---------------------------------------------------------------------------------------------- /metrics
async def test_metrics_need_a_token_with_the_metrics_scope(
    client: httpx.AsyncClient, admin_headers: dict[str, str], ingest_headers: dict[str, str]
) -> None:
    assert (await client.get(METRICS)).status_code == 401
    assert (await client.get(METRICS, headers=admin_headers)).status_code == 401  # a login is not a token
    assert (await client.get(METRICS, headers=ingest_headers)).status_code == 403  # ingest+gate: wrong scope
    _, read_token = await make_token("ro", ["read"])
    assert (await client.get(METRICS, headers={"X-Tokiwa-Token": read_token})).status_code == 403
    _, bad = await make_token("revoked", ["metrics"], revoked=True)
    assert (await client.get(METRICS, headers={"X-Tokiwa-Token": bad})).status_code == 401


async def test_a_metrics_token_can_read_the_metrics_and_nothing_else(client: httpx.AsyncClient) -> None:
    _, prom = await make_token("prom", ["metrics"])
    headers = {"X-Tokiwa-Token": prom}
    assert (await client.post(BATCH, headers=headers, json={"events": [_event(1)]})).status_code == 403
    assert (await client.post(HEARTBEAT, headers=headers)).status_code == 403
    assert (await client.get("/api/v1/gate/policy", headers=headers)).status_code == 403
    for path in (
        "/api/v1/alerts",
        "/api/v1/tokens",
        "/api/v1/health/ready",
    ):  # user routes want a login, not a token
        assert (await client.get(path, headers=headers)).status_code in (401, 403), path
    assert (await client.get(METRICS, headers=headers)).status_code == 200


async def test_an_admin_can_create_a_metrics_token_over_the_api(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    r = await client.post(
        "/api/v1/tokens", headers=admin_headers, json={"name": "prom", "scopes": ["metrics"]}
    )
    assert r.status_code == 201 and r.json()["scopes"] == ["metrics"]
    ok = await client.get(METRICS, headers={"Authorization": f"Bearer {r.json()['token']}"})
    assert ok.status_code == 200 and ok.headers["content-type"].startswith("text/plain; version=0.0.4")


async def test_metrics_content_names_no_secret_and_escapes_labels(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    _, prom = await make_token("prom", ["metrics"])
    _, sensor = await make_token('web "1"\\\nx', ["ingest"], minutes_ago=30)  # a hostile-looking name
    _, secret_holder = await make_token("quiet", ["ingest"], minutes_ago=2)
    body = await client.post(
        BATCH, headers={"X-Tokiwa-Token": sensor}, json={"events": [_event(1), _event(2)]}
    )
    assert body.status_code == 200
    text = (await client.get(METRICS, headers={"X-Tokiwa-Token": prom})).text
    for plain in (prom, sensor, secret_holder):
        assert (
            plain not in text and plain.split("_", 1)[-1][:12] not in text
        )  # never the value, nor a chunk of it
    assert "tkw_" not in text
    for name in (
        "tokiwa_ingest_events_total",
        "tokiwa_triage_backlog_alerts",
        "tokiwa_llm_spent_usd",
        "tokiwa_notify_outbox_unreached",
        "tokiwa_sensors_silent",
        "tokiwa_sensor_last_seen_timestamp_seconds",
        "tokiwa_ready_check_ok",
    ):
        assert f"# TYPE {name} " in text, name
    assert 'tokiwa_ingest_events_total{result="accepted"} 2' in text
    assert 'token="web \\"1\\"\\\\\\nx"' in text  # escaped: \" \\ \n, and no raw newline inside a label
    assert "\nweb" not in text and text.endswith("\n")
    for line in text.splitlines():  # every sample line is `name{labels} value` or `name value`
        assert line.startswith("#") or len(line.rsplit(" ", 1)) == 2


def test_label_escaping() -> None:
    assert metrics.escape_label('a"b\\c\nd') == 'a\\"b\\\\c\\nd'


# ---------------------------------------------------------------------------------------------- heartbeat
async def test_heartbeat_moves_last_used_and_nothing_else(client: httpx.AsyncClient) -> None:
    tid, tok = await make_token("agent", ["ingest"], minutes_ago=60)
    before = await _last_used(tid)
    r = await client.post(HEARTBEAT, headers={"X-Tokiwa-Token": tok})
    assert r.status_code == 204 and r.content == b""
    after = await _last_used(tid)
    assert after is not None and before is not None and after - before > timedelta(minutes=50)
    assert counters.get(counters.INGEST_HEARTBEATS) == 1
    assert (await client.get("/api/v1/health")).json() == {"status": "ok"}


async def test_heartbeat_auth_and_size(client: httpx.AsyncClient) -> None:
    assert (await client.post(HEARTBEAT)).status_code == 401
    _, ro = await make_token("ro", ["read"])
    assert (await client.post(HEARTBEAT, headers={"X-Tokiwa-Token": ro})).status_code == 403
    _, tok = await make_token("agent", ["ingest"])
    small = await client.post(HEARTBEAT, headers={"X-Tokiwa-Token": tok}, content=b'{"host": "a"}')
    assert small.status_code == 204  # a body is tolerated and ignored
    big = await client.post(HEARTBEAT, headers={"X-Tokiwa-Token": tok}, content=b"x" * 5000)
    assert big.status_code == 413


# ---------------------------------------------------------------------------------------------- reserved prefix
@pytest.mark.parametrize("dataset", ["tokiwa.self", "tokiwa.selfmon.silence", "TOKIWA.Self"])
async def test_the_tokiwa_dataset_prefix_is_refused_from_every_token(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], dataset: str
) -> None:
    r = await client.post(
        BATCH, headers=ingest_headers, json={"events": [_event(1), _event(2, dataset=dataset)]}
    )
    assert (
        r.status_code == 422
    )  # not 401 / 403: the shippers keep and retry those for ever, and drop a 422 batch
    assert counters.get(counters.INGEST_BATCHES_RESERVED) == 1
    ok = await client.post(
        BATCH, headers=ingest_headers, json={"events": [_event(3, dataset="tokiwa_app.log")]}
    )
    assert ok.status_code == 200  # only the reserved prefix, not a lookalike


async def test_a_bound_token_cannot_use_the_prefix_either(client: httpx.AsyncClient) -> None:
    from tokiwa.cli import _create_token

    plain = await _create_token("bound", ["ingest"], allowed_datasets=["tokiwa.*"])
    r = await client.post(
        BATCH, headers={"X-Tokiwa-Token": plain}, json={"events": [_event(1, dataset="tokiwa.self")]}
    )
    assert r.status_code == 422


async def test_no_forged_self_monitoring_alert_can_come_through_ingest(
    client: httpx.AsyncClient, ingest_headers: dict[str, str]
) -> None:
    from .conftest import alerts

    fake = _event(
        1, dataset="tokiwa.self", labels={"health.type": "silent"}, message="sensor silent: edge-gate"
    )
    assert (await client.post(BATCH, headers=ingest_headers, json={"events": [fake]})).status_code == 422
    for rule in ("system.sensor_silent", "system.llm_budget", "system.triage_backlog"):
        assert await alerts(rule) == []


# ---------------------------------------------------------------------------------------------- 429 keeps it alive
async def test_a_rate_limited_sender_is_not_silent(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TOKIWA_SERVER__INGEST_EVENTS_PER_SECOND", "1")
    monkeypatch.setenv("TOKIWA_SERVER__INGEST_BURST_SECONDS", "1")
    reset_settings_cache()
    tid, tok = await make_token("busy-agent", ["ingest"], minutes_ago=0)
    headers = {"X-Tokiwa-Token": tok}
    first = await client.post(BATCH, headers=headers, json={"events": [_event(i) for i in range(20)]})
    assert first.status_code == 200
    from .conftest import set_token

    old = utcnow() - timedelta(minutes=45)
    await set_token(tid, last_used=old)
    second = await client.post(BATCH, headers=headers, json={"events": [_event(100)]})
    assert second.status_code == 429 and "Retry-After" in second.headers
    refreshed = await _last_used(tid)
    assert refreshed is not None and refreshed - old > timedelta(
        minutes=40
    )  # the 429 rolled back the dependency's write
    assert counters.get(counters.INGEST_BATCHES_THROTTLED) == 1
    # a flood of rejected requests does not become a flood of writes: one refresh per token per minute
    await set_token(tid, last_used=old)
    again = await client.post(BATCH, headers=headers, json={"events": [_event(101)]})
    assert again.status_code == 429
    assert await _last_used(tid) == old
