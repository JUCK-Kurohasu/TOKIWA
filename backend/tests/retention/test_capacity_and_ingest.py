"""Capacity state, degraded storage, 503 on storage errors, readiness, per-token rate limit (audit #171, #231)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError

from tokiwa import runtime
from tokiwa.config import Settings, ServerSettings, reset_settings_cache
from tokiwa.db.models.telemetry import EventRow
from tokiwa.db.session import session_scope
from tokiwa.pipeline.store import store_events
from tokiwa.retention import capacity, ingest_guard
from tokiwa.schemas.events import Endpoint, Event, EventKind, HttpInfo

BATCH_URL = "/api/v1/ingest/events"


def _event_json(i: int = 0, **extra: Any) -> dict[str, Any]:
    return {
        "id": f"cap-{i}",
        "kind": "http",
        "dataset": "gate.http",
        "source": {"ip": "203.0.113.50"},
        "http": {
            "method": "POST",
            "path": "/login",
            "status": 200,
            "request_body": "user=a&pass=b",
            "headers": {"x-trace": "1"},
        },
        "raw": {"line": "original record"},
        **extra,
    }


def _usage(monkeypatch: pytest.MonkeyPatch, free_percent: float, *, keep_state: bool = False) -> None:
    class Usage:
        total = 1000
        free = int(10 * free_percent)
        used = 1000 - int(10 * free_percent)

    monkeypatch.setattr("tokiwa.retention.capacity.shutil.disk_usage", lambda _p: Usage)
    if keep_state:
        capacity._measured_mono = None  # force a re-measure but remember the previous state
    else:
        capacity.reset()


def test_job_registration_does_not_depend_on_runtime_service_packages() -> None:
    import tokiwa.api.routes.readiness  # noqa: F401  (what create_app imports)

    assert {"retention.purge", "retention.capacity"} <= set(runtime.jobs())


async def test_states_have_hysteresis(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    _usage(monkeypatch, 4.5)
    assert capacity.current().degraded and capacity.current().pressure
    _usage(
        monkeypatch, 5.5, keep_state=True
    )  # above the entry threshold (5), below the exit threshold (5 + 1)
    assert capacity.current().degraded
    _usage(monkeypatch, 6.5, keep_state=True)
    assert not capacity.current().degraded and capacity.current().pressure  # 10% pressure: leaves above 11%
    _usage(monkeypatch, 12.0, keep_state=True)
    assert not capacity.current().pressure


async def test_unknown_capacity_never_degrades(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_DATABASE__URL", "postgresql+asyncpg://u:p@db.invalid/x")  # no disk we can see
    reset_settings_cache()
    capacity.reset()
    state = capacity.current()
    assert (
        state.free_fraction is None
        and not state.degraded
        and not state.pressure
        and state.source == "unknown"
    )


async def test_db_size_cap_drives_pressure(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_RETENTION__MAX_DB_MB", "10")
    reset_settings_cache()
    monkeypatch.setattr("tokiwa.retention.capacity.db_file_bytes", lambda _p: 9_500_000)  # of 10 MiB
    capacity.reset()
    state = capacity.current()
    assert "db_size" in state.source and state.pressure and not state.degraded  # ~9% left


@pytest.mark.usefixtures("db")
async def test_slim_event_keeps_detection_inputs_in_memory_and_strips_the_stored_copy() -> None:
    e = Event(
        id="slim-1",
        kind=EventKind.HTTP,
        dataset="gate.http",
        source=Endpoint(ip="203.0.113.7"),
        http=HttpInfo(path="/p", request_body="body", headers={"a": "b"}, header_order=["a"]),
        raw={"x": 1},
    )
    async with session_scope() as s:
        await store_events(s, [e], slim=True)
    assert e.http is not None and e.http.request_body == "body" and e.raw == {"x": 1}  # in-memory untouched
    async with session_scope() as s:
        row = (await s.execute(select(EventRow).where(EventRow.id == "slim-1"))).scalar_one()
    assert row.http_path == "/p"  # columns stay
    assert "storage_degraded" in row.tags
    assert row.data["labels"]["ingest.storage"] == "degraded"
    assert "raw" not in row.data
    assert not row.data["http"].get("request_body") and not row.data["http"].get("headers")
    assert not row.data["http"].get("header_order")


async def test_ingest_while_degraded_still_detects_and_alerts_but_stores_no_body(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _usage(monkeypatch, 3.0)
    # the SQL injection sits in the body: detection must see it even though it is not stored afterwards
    ev = _event_json(1)
    ev["http"]["request_body"] = "q=1' UNION SELECT username,password FROM users--"
    ev["http"]["path"] = "/search"
    r = await client.post(BATCH_URL, json={"events": [ev]}, headers=ingest_headers)
    assert r.status_code == 200 and r.json()["accepted"] == 1
    assert r.json()["alerts"] >= 1
    async with session_scope() as s:
        row = (await s.execute(select(EventRow).where(EventRow.id == "cap-1"))).scalar_one()
    assert (
        "storage_degraded" in row.tags and not row.data["http"].get("request_body") and "raw" not in row.data
    )
    assert capacity.slimmed_total() >= 1


async def test_ingest_in_normal_state_stores_everything(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _usage(monkeypatch, 80.0)
    await client.post(BATCH_URL, json={"events": [_event_json(2)]}, headers=ingest_headers)
    async with session_scope() as s:
        row = (await s.execute(select(EventRow).where(EventRow.id == "cap-2"))).scalar_one()
    assert (
        row.data["http"]["request_body"] == "user=a&pass=b"
        and row.data["raw"]
        and "storage_degraded" not in row.tags
    )


# ---- 503 ------------------------------------------------------------------------------------------------
def _disk_full() -> OperationalError:
    return OperationalError("INSERT INTO events", {}, Exception("database or disk is full"))


async def test_storage_error_is_503_with_retry_after_not_500_and_not_a_silent_200(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def failing_add(self: Any, *a: Any, **k: Any) -> None:
        raise _disk_full()

    monkeypatch.setenv("TOKIWA_SERVER__INGEST_RETRY_AFTER_SECONDS", "17")
    reset_settings_cache()
    # the failure happens where the rows are written: store_events must raise it (not skip every row)
    monkeypatch.setattr("tokiwa.pipeline.service.store_events", _raising_store)
    r = await client.post(BATCH_URL, json={"events": [_event_json(3)]}, headers=ingest_headers)
    assert r.status_code == 503, r.text
    assert r.headers["retry-after"] == "17"
    assert "disk" not in r.text  # no internals in the body
    total, failed = ingest_guard.window_stats(300)
    assert (total, failed) == (1, 1)


async def _raising_store(session: Any, events: Any, **kw: Any) -> list[str]:
    raise _disk_full()


@pytest.mark.usefixtures("db")
async def test_store_events_raises_storage_errors_but_still_isolates_a_bad_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    e = Event(id="dup", kind=EventKind.HTTP, dataset="gate.http")
    async with session_scope() as s:
        assert await store_events(s, [e], slim=False) == []
    async with session_scope() as s:  # a duplicate key is one row's problem: reported, not raised
        assert await store_events(
            s, [Event(id="dup", kind=EventKind.HTTP, dataset="gate.http")], slim=False
        ) == ["dup"]

    class Boom:
        def begin_nested(self) -> Any:
            raise _disk_full()

    with pytest.raises(OperationalError):
        await store_events(Boom(), [e], slim=False)  # type: ignore[arg-type]
    assert not ingest_guard.is_storage_error(IntegrityError("x", {}, Exception("dup")))
    assert ingest_guard.is_storage_error(_disk_full())


async def test_other_errors_stay_500(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def bug(session: Any, events: Any, **kw: Any) -> list[str]:
        raise RuntimeError("bug")

    monkeypatch.setattr("tokiwa.pipeline.service.store_events", bug)
    transport = httpx.ASGITransport(app=client._transport.app, raise_app_exceptions=False)  # type: ignore[attr-defined]
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        r = await c.post(BATCH_URL, json={"events": [_event_json(4)]}, headers=ingest_headers)
    assert r.status_code == 500


# ---- readiness --------------------------------------------------------------------------------------------
async def test_anonymous_health_is_unchanged_even_when_the_disk_is_nearly_full(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _usage(monkeypatch, 1.0)
    r = await client.get("/api/v1/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


async def test_ready_needs_a_login(client: httpx.AsyncClient) -> None:
    assert (await client.get("/api/v1/health/ready")).status_code == 401


async def test_ready_ok_degraded_and_strict(
    client: httpx.AsyncClient, admin_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _usage(monkeypatch, 80.0)
    body = (await client.get("/api/v1/health/ready", headers=admin_headers)).json()
    assert body["status"] == "ok" and body["checks"]["database_write"]["status"] == "ok"
    assert body["checks"]["storage"]["free_percent"] == 80.0

    _usage(monkeypatch, 3.0)
    r = await client.get("/api/v1/health/ready", headers=admin_headers)
    body = r.json()
    assert r.status_code == 200 and body["status"] == "degraded"
    assert body["checks"]["storage"]["degraded"] is True and body["checks"]["storage"]["slimmed_events"] == 0
    strict = await client.get("/api/v1/health/ready?strict=true", headers=admin_headers)
    assert strict.status_code == 503


async def test_ready_reports_ingest_failures_and_a_failing_write(
    client: httpx.AsyncClient, admin_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _usage(monkeypatch, 80.0)
    for _ in range(4):
        ingest_guard.record(False)
    ingest_guard.record(True)
    body = (await client.get("/api/v1/health/ready", headers=admin_headers)).json()
    assert body["checks"]["ingest"]["status"] == "degraded" and body["checks"]["ingest"]["failures"] == 4

    async def broken() -> dict[str, Any]:
        return {"status": "degraded", "detail": "write failed (OperationalError)"}

    monkeypatch.setattr("tokiwa.api.routes.readiness._write_probe", broken)
    body = (await client.get("/api/v1/health/ready", headers=admin_headers)).json()
    assert body["status"] == "degraded" and body["checks"]["database_write"]["status"] == "degraded"


async def test_retention_status_is_admin_only(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    assert (await client.get("/api/v1/retention/status")).status_code == 401
    body = (await client.get("/api/v1/retention/status?plan=true", headers=admin_headers)).json()
    assert body["enabled"] is True and body["settings"]["audit_days"] == 0 and body["plan"]["dry_run"] is True


# ---- rate limit ---------------------------------------------------------------------------------------------
def _cfg(**kw: Any) -> ServerSettings:
    return ServerSettings(**kw)


def test_rate_limit_is_off_by_default() -> None:
    assert ingest_guard.limiter.check("t", events=10**6, nbytes=10**9, cfg=_cfg()) is None


def test_bucket_admits_a_batch_larger_than_the_burst_then_asks_to_wait_for_the_debt() -> None:
    cfg = _cfg(ingest_events_per_second=10, ingest_burst_seconds=5)  # bucket holds 50 events
    lim = ingest_guard.limiter
    assert lim.check("t", events=500, nbytes=0, cfg=cfg, now=1000.0) is None  # never "fits", still admitted
    wait = lim.check("t", events=1, nbytes=0, cfg=cfg, now=1000.0)
    assert wait == 45  # debt of 450 events at 10/s
    assert lim.check("t", events=1, nbytes=0, cfg=cfg, now=1000.0 + 44) is not None
    assert lim.check("t", events=1, nbytes=0, cfg=cfg, now=1000.0 + 46) is None  # debt repaid
    assert lim.check("other-token", events=1, nbytes=0, cfg=cfg, now=1000.0) is None  # per token


def test_bytes_bucket_is_independent() -> None:
    cfg = _cfg(ingest_bytes_per_second=1000, ingest_burst_seconds=1)
    assert ingest_guard.limiter.check("t", events=1, nbytes=5000, cfg=cfg, now=0.0) is None
    assert ingest_guard.limiter.check("t", events=1, nbytes=1, cfg=cfg, now=0.0) == 4


async def test_ingest_answers_429_with_retry_after_when_over_the_limit(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TOKIWA_SERVER__INGEST_EVENTS_PER_SECOND", "1")
    monkeypatch.setenv("TOKIWA_SERVER__INGEST_BURST_SECONDS", "1")
    reset_settings_cache()
    first = await client.post(
        BATCH_URL, json={"events": [_event_json(10), _event_json(11)]}, headers=ingest_headers
    )
    assert first.status_code == 200
    second = await client.post(BATCH_URL, json={"events": [_event_json(12)]}, headers=ingest_headers)
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1
    async with session_scope() as s:
        ids = set((await s.execute(select(EventRow.id))).scalars())
    assert "cap-12" not in ids and {"cap-10", "cap-11"} <= ids
