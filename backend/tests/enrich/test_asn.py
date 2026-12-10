"""Issue #250: ASN data from an operator-placed IP2Location-LITE-style CSV, for display only."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from tokiwa.bus import bus
from tokiwa.config import RedactionSettings, Settings, reset_settings_cache
from tokiwa.correlate.service import _correlation_keys
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.session import session_scope
from tokiwa.enrich import asn
from tokiwa.enrich.asn import AsnEnricher
from tokiwa.enrich.base import registered_enrichers
from tokiwa.gate.capture import EventBuilder, Exchange
from tokiwa.schemas.events import Endpoint, Event, EventKind
from tokiwa.util import utcnow

A1, A2 = "203.0.113.7", "198.51.100.77"  # two different /24s, one ASN
OTHER = "192.0.2.9"
V6 = "2001:db8:aaaa::5"


@pytest.fixture(autouse=True)
def _fresh_asn_state() -> Iterator[None]:
    asn.reset()
    yield
    asn.reset()


def _row(cidr: str, asn_: str, name: str) -> str:
    net = ipaddress.ip_network(cidr)
    return f'"{int(net.network_address)}","{int(net.broadcast_address)}","{cidr}","{asn_}","{name}"'


V4_LINES = [
    '"0","16777215","0.0.0.0/8","-","-"',  # unassigned: skipped, counted apart from malformed
    _row("203.0.113.0/24", "64500", "Example Transit"),
    _row("198.51.100.0/24", "64500", "Example Transit"),
    _row("192.0.2.0/24", "64501", "Other Net"),
    "",  # blank line
    '"x","y","z","1","broken"',  # malformed: not integers
    '"5","1","1.0.0.0/8","64502","start after end"',  # malformed
    '"1","2","1.0.0.0/8"',  # malformed: too few columns
    '"1","2","1.0.0.0/8","99999999999","asn too large"',  # malformed
    '"1","4294967296","1.0.0.0/8","64502","bound beyond IPv4"',  # malformed
    '"1","2","1.0.0.0/8","' + "9" * 5000 + '","huge digit string"',  # malformed, and must not break the file
    _row("203.0.113.0/25", "64999", "overlaps an earlier range"),  # overlapping: skipped
]
V6_LINES = [
    _row("2001:db8::/32", "64502", "V6 Net"),
    '"0","340282366920938463463374607431768211455","::/0","-","-"',  # unassigned
]


def _write(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _configure(monkeypatch: pytest.MonkeyPatch, *paths: Path, attribution: str = "") -> None:
    monkeypatch.setenv("TOKIWA_DETECTION__ASN_CSV_FILES", json.dumps([str(p) for p in paths]))
    if attribution:
        monkeypatch.setenv("TOKIWA_DETECTION__ASN_ATTRIBUTION", attribution)
    reset_settings_cache()


@pytest.fixture
async def loaded(settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    v4 = _write(tmp_path / "asn-v4.csv", V4_LINES)
    v6 = _write(tmp_path / "asn-v6.csv", V6_LINES)
    _configure(monkeypatch, v4, v6, attribution="ASN data: Example Data Co. (licence is the operator's duty)")
    assert await asn.reload_now(force=True)
    return v4, v6


# ------------------------------------------------------------------------------------------- parsing / lookup


async def test_lookup_and_counts(loaded: tuple[Path, Path]) -> None:
    st = asn.status()
    assert st["status"] == "ok" and st["reason"] is None
    assert (st["ranges_v4"], st["ranges_v6"]) == (3, 1)
    assert st["unassigned_skipped"] == 2
    assert st["malformed_skipped"] == 6
    assert st["overlapping_skipped"] == 1
    assert "path" not in json.dumps(st)  # counts only

    rec = asn.lookup_ip(A1)
    assert rec is not None and (rec.asn, rec.org) == (64500, "Example Transit")
    rec2 = asn.lookup_ip(A2)
    assert rec2 is not None and rec2.asn == 64500
    assert (rec3 := asn.lookup_ip(OTHER)) is not None and rec3.asn == 64501
    assert (rec6 := asn.lookup_ip(V6)) is not None and (rec6.asn, rec6.org) == (64502, "V6 Net")
    mapped = asn.lookup_ip("::ffff:203.0.113.7")
    assert mapped is not None and mapped.asn == 64500
    assert asn.lookup_ip("203.0.113.0") is not None and asn.lookup_ip("203.0.113.255") is not None  # edges
    assert asn.lookup_ip("203.0.114.1") is None  # in no listed range
    assert asn.lookup_ip("8.8.8.8") is None  # inside the unassigned 0.0.0.0/8? no: simply not listed
    assert asn.lookup_ip("0.1.2.3") is None  # unassigned range: skipped, so no answer
    assert asn.lookup_ip("2001:db9::1") is None
    assert asn.lookup_ip("not-an-ip") is None and asn.lookup_ip(None) is None


async def test_row_content_is_never_logged(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _configure(monkeypatch, _write(tmp_path / "a.csv", V4_LINES))
    with caplog.at_level(logging.DEBUG, logger="tokiwa.enrich.asn"):
        await asn.reload_now(force=True)
    text = caplog.text
    assert "6 malformed" in text
    assert "broken" not in text and "huge digit" not in text and "start after end" not in text


# ------------------------------------------------------------------------------------------- the enricher


def test_registered_after_ip_prefix() -> None:
    from tokiwa.pipeline.service import get_enrichers

    get_enrichers()  # imports the package
    order = [c.id for c in registered_enrichers()]
    assert order.index("ip_prefix") < order.index("asn") < order.index("campaign")


async def test_fills_the_source_only_and_discards_what_the_sender_sent(
    loaded: tuple[Path, Path], make_http_event: Callable[..., Event]
) -> None:
    hit = make_http_event(ip=A1)
    miss = make_http_event(ip="8.8.8.8")
    assert hit.source and hit.destination and miss.source
    hit.source.asn, hit.source.asn_org = 1, "forged"
    hit.destination.asn, hit.destination.asn_org = 2, "forged destination"
    miss.source.asn, miss.source.asn_org = 3, "forged, and the address is in no range"
    no_source = Event(kind=EventKind.CUSTOM, dataset="x.y", destination=Endpoint(ip=A2, asn=4, asn_org="x"))
    await AsnEnricher().enrich([hit, miss, no_source])
    assert hit.source.asn == 64500 and hit.source.asn_org == "Example Transit"
    assert hit.destination.asn is None and hit.destination.asn_org is None
    assert miss.source.asn is None and miss.source.asn_org is None
    assert no_source.destination and no_source.destination.asn is None


async def test_no_file_configured_leaves_the_fields_empty(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    ev = make_http_event(ip=A1)
    assert ev.source
    ev.source.asn, ev.source.asn_org = 64500, "forged"
    await AsnEnricher().enrich([ev])
    assert ev.source.asn is None and ev.source.asn_org is None
    assert asn.status() == {"status": "not_configured"} and asn.reason() == "not_configured"
    assert await asn.reload_now(force=True) is False


async def test_enrich_never_loads_by_itself(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make_http_event: Callable[..., Event]
) -> None:
    _configure(monkeypatch, _write(tmp_path / "a.csv", V4_LINES))
    ev = make_http_event(ip=A1)
    await AsnEnricher().enrich([ev])  # configured, but the start-up load has not run
    assert ev.source and ev.source.asn is None and asn.reason() == "loading"


# ------------------------------------------------------------------------------------------- failure / reload


async def test_health_check_shows_a_failed_load_without_paths(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tokiwa.api.routes.health import system_checks

    assert system_checks(admin=True)["asn"] == {"status": "not_configured"}  # not degraded when unused
    missing = tmp_path / "secret-name-asn.csv"
    _configure(monkeypatch, missing)
    await asn._load_at_startup()
    check = system_checks(admin=True)["asn"]
    assert check["status"] == "degraded" and check["reason"] == "load_failed"
    assert "secret-name-asn" not in json.dumps(check)  # counts only, never a path


async def test_missing_file_fails_open_with_an_error_in_the_log(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _configure(monkeypatch, tmp_path / "does-not-exist.csv")
    with caplog.at_level(logging.ERROR, logger="tokiwa.enrich.asn"):
        await asn._load_at_startup()  # must not raise
    assert [r for r in caplog.records if r.levelno == logging.ERROR]
    assert asn.current_table() is None
    assert asn.reason() == "load_failed" and asn.status()["status"] == "degraded"
    caplog.clear()
    assert await asn.reload_now() is False  # unchanged signature: no retry, no repeated error per tick
    assert not caplog.records


async def test_reload_follows_the_file_and_keeps_the_last_good_table(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = _write(tmp_path / "a.csv", [_row("203.0.113.0/24", "64500", "Old Name")])
    _configure(monkeypatch, f)
    await asn.reload_now(force=True)
    rec = asn.lookup_ip(A1)
    assert rec is not None and rec.org == "Old Name"
    assert await asn.reload_now() is False  # nothing changed

    _write(f, [_row("203.0.113.0/24", "64777", "New Name")])
    st = f.stat()
    os.utime(
        f, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000)
    )  # a distinct mtime, whatever the fs resolution
    assert await asn.reload_now() is True
    rec = asn.lookup_ip(A1)
    assert rec is not None and (rec.asn, rec.org) == (64777, "New Name")

    _write(f, ["this is not a csv file", '"1","2"'])  # replaced by a broken file
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns + 9_000_000_000))
    assert await asn.reload_now() is True
    rec = asn.lookup_ip(A1)
    assert rec is not None and rec.asn == 64777  # stale beats blind
    s = asn.status()
    assert s["stale"] is True and s["status"] == "degraded"


async def test_one_unreadable_file_does_not_hide_the_others(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(monkeypatch, tmp_path / "missing.csv", _write(tmp_path / "ok.csv", V4_LINES))
    await asn.reload_now(force=True)
    assert asn.lookup_ip(A1) is not None
    assert asn.status()["files_failed"] == 1


# ------------------------------------------------------------------------------------------- the API


async def _incident(ips: list[str], inc_id: str = "inc-asn") -> None:
    now = utcnow()
    async with session_scope() as s:
        s.add(
            IncidentRow(
                id=inc_id, title="t", severity="high", status="open", category="exploit_attempt",
                first_seen=now, last_seen=now, source_ips=ips,
            )
        )  # fmt: skip


async def test_endpoint_groups_two_slash24s_into_one_asn(
    loaded: tuple[Path, Path], client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    assert await asn.reload_now(force=True)  # the app's start-up hook found nothing configured; load again
    await _incident([A2, A1, OTHER, V6, "8.8.8.8", A1])
    r = await client.get("/api/v1/incidents/inc-asn/asn-groups", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["available"] is True and body["reason"] is None and body["truncated"] is False
    assert body["attribution"].startswith("ASN data: Example Data Co.")
    by_asn = {g["asn"]: g for g in body["groups"]}
    assert sorted(by_asn[64500]["ips"]) == sorted([A1, A2])
    assert len(by_asn[64500]["ips"]) == 2 and by_asn[64500]["asn_org"] == "Example Transit"
    assert body["groups"][0]["asn"] == 64500  # the biggest group first
    assert by_asn[64501]["ips"] == [OTHER] and by_asn[64502]["ips"] == [V6]
    assert body["unknown"] == ["8.8.8.8"]
    assert (await client.get("/api/v1/incidents/nope/asn-groups", headers=admin_headers)).status_code == 404
    assert (await client.get("/api/v1/incidents/inc-asn/asn-groups")).status_code == 401


async def test_endpoint_without_data(client: httpx.AsyncClient, admin_headers: dict[str, str]) -> None:
    await _incident([A1])
    body = (await client.get("/api/v1/incidents/inc-asn/asn-groups", headers=admin_headers)).json()
    assert body == {
        "available": False,
        "reason": "not_configured",
        "attribution": "",
        "groups": [],
        "unknown": [],
        "truncated": False,
    }


async def test_endpoint_reports_a_failed_load(
    settings: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    _configure(monkeypatch, tmp_path / "gone.csv")
    await asn.reload_now(force=True)
    await _incident([A1])
    body = (await client.get("/api/v1/incidents/inc-asn/asn-groups", headers=admin_headers)).json()
    assert body["available"] is False and body["reason"] == "load_failed" and body["groups"] == []
    assert "gone.csv" not in json.dumps(body)


# ------------------------------------------------------------------------------------------- display only


def _alert(source_ip: str, **entities: str) -> AlertRow:
    now = utcnow()
    return AlertRow(
        id=f"al-{source_ip}", fingerprint=source_ip, rule_id="r", detector="d", title="t", severity="high",
        category="exploit_attempt", source_ip=source_ip, entities=dict(entities), evidence_event_ids=[],
        first_seen=now, last_seen=now,
    )  # fmt: skip


async def test_asn_is_not_a_correlation_key(loaded: tuple[Path, Path]) -> None:
    for ip in (A1, A2):
        row = _alert(ip, asn="64500", asn_org="Example Transit", source_asn="64500")
        keys = _correlation_keys(row, set())
        assert set(keys.values()) <= {"ip", "session", "campaign", "hostport", "cve"}
        assert not any("asn" in k.lower() or "64500" in k for k in keys)
    assert not set(_correlation_keys(_alert(A1), set())) & set(_correlation_keys(_alert(A2), set()))


def _gate_events(ip: str, path: str) -> list[Event]:
    ex = Exchange(
        method="GET",
        scheme="https",
        path=path,
        query="",
        raw_headers=[(b"host", b"shop.example"), (b"user-agent", b"curl/8.5.0")],
        client_ip=ip,
        client_port=40000,
        server_ip="10.0.0.5",
        server_port=8080,
    )
    ex.status = 200
    return EventBuilder(sensor_id="gate-1", capture_body_bytes=4096, redaction=RedactionSettings()).build(ex)


async def test_same_asn_never_merges_incidents_or_shapes_proposals(
    loaded: tuple[Path, Path],
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    ingest_headers: dict[str, str],
    mock_llm: Any,
) -> None:
    r = await client.post(
        "/api/v1/deception/assets",
        json={"kind": "decoy_path", "name": "staging console", "path": "/staging-console/"},
        headers=admin_headers,
    )
    assert r.status_code in (200, 201), r.text
    events = _gate_events(A1, "/staging-console/") + _gate_events(A2, "/staging-console/")
    r = await client.post(
        "/api/v1/ingest/events",
        json={"events": [e.model_dump(mode="json") for e in events]},
        headers=ingest_headers,
    )
    assert r.status_code == 200, r.text
    for _ in range(3):
        await bus.drain()

    # the events were enriched (the same ASN, two /24s) ...
    stored = (await client.get("/api/v1/events?limit=50", headers=admin_headers)).json()["items"]
    assert {e["source"]["asn"] for e in stored if e.get("source", {}).get("ip") in (A1, A2)} == {64500}
    # ... and still: separate incidents, one per address
    incidents = (await client.get("/api/v1/incidents?limit=50", headers=admin_headers)).json()["items"]
    mine = [i for i in incidents if set(i["source_ips"]) & {A1, A2}]
    assert len(mine) == 2 and all(len(i["source_ips"]) == 1 for i in mine), mine
    # ... and no proposal targets a range or names an ASN
    actions = (await client.get("/api/v1/response/actions?limit=50", headers=admin_headers)).json()["items"]
    assert actions, "the control: a critical decoy trip proposes a block"
    for a in actions:
        assert a["target"] in (A1, A2), a
        assert "64500" not in json.dumps(a) and "asn" not in json.dumps(a).lower()
