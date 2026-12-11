"""``tokiwa data purge|export`` (audit #158, finding L17-04)."""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from typer.testing import CliRunner

from tokiwa import cli
from tokiwa.config import Settings
from tokiwa.data_subject import canonical_cidr, canonical_ip, subject_hmac
from tokiwa.db import session as dbsession
from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.deception import DeceptionTripRow
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.models.llm import LLMCallRow
from tokiwa.db.models.telemetry import ActorSessionRow, EventRow
from tokiwa.pipeline.store import store_events
from tokiwa.schemas.events import Endpoint, Event, EventKind, HttpInfo
from tokiwa.util import utcnow

SUBJECT = "198.51.100.1"
NEIGHBOUR = "198.51.100.15"  # must not match SUBJECT by substring
PII = "tel=090-1234-5678"


def _event(ip: str, session_id: str, ago: timedelta) -> Event:
    return Event(
        timestamp=utcnow() - ago,
        kind=EventKind.HTTP,
        dataset="gate.http",
        source=Endpoint(ip=ip),
        session_id=session_id,
        http=HttpInfo(method="POST", path="/signup", request_body=PII if ip == SUBJECT else "x=1"),
    )


def _llm(cid: str, text: str, related: dict[str, str] | None = None) -> LLMCallRow:
    return LLMCallRow(
        id=cid, created_at=utcnow(), provider="mock", model="m", tier="fast", purpose="triage", prompt_version="v",
        status="ok", input_tokens=1, output_tokens=1, cache_read_tokens=0, cache_write_tokens=0,
        web_search_requests=0, cost_usd=0.01, latency_ms=1.0, related=related or {}, request_redacted=text,
        response_text="ok",
    )  # fmt: skip


async def _seed() -> dict[str, str]:
    dbsession.init_engine()
    try:
        await dbsession.create_all()
        subj = _event(SUBJECT, "sess-subj", timedelta(days=10))
        recent = _event(SUBJECT, "sess-subj", timedelta(minutes=1))
        other = _event(NEIGHBOUR, "sess-other", timedelta(minutes=1))
        async with dbsession.session_scope() as s:
            await store_events(s, [subj, recent, other])
            now = utcnow()
            for sid, ip in (("sess-subj", SUBJECT), ("sess-other", NEIGHBOUR)):
                s.add(
                    ActorSessionRow(
                        id=sid, source_ip=ip, client_fingerprint="f", first_seen=now, last_seen=now
                    )
                )
            s.add(
                DeceptionTripRow(
                    id="trip-1", timestamp=now, asset_id="a", asset_kind="decoy_path", event_id=subj.id,
                    source_ip=SUBJECT, trip_type="decoy_path", detail={"path": "/.env"},
                )
            )  # fmt: skip
            for aid, ip in (("alert-subj", SUBJECT), ("alert-other", NEIGHBOUR)):
                s.add(
                    AlertRow(
                        id=aid, fingerprint=aid, rule_id="r", detector="d", title="t", severity="high",
                        category="web_attack", source_ip=ip, details={"excerpt": PII},
                    )
                )  # fmt: skip
            s.add(_llm("llm-text", f"evidence: {SUBJECT} sent {PII}"))
            s.add(_llm("llm-related", "no ip here", {"alert_id": "alert-subj"}))
            s.add(_llm("llm-other", f"evidence: {NEIGHBOUR} sent x=1"))
        return {"subj": subj.id, "recent": recent.id, "other": other.id}
    finally:
        await dbsession.dispose_engine()


async def _state() -> dict[str, Any]:
    dbsession.init_engine()
    try:
        async with dbsession.session_scope() as s:
            return {
                "events": set((await s.execute(select(EventRow.id))).scalars()),
                "sessions": set((await s.execute(select(ActorSessionRow.id))).scalars()),
                "trips": set((await s.execute(select(DeceptionTripRow.id))).scalars()),
                "alert_details": {a.id: a.details for a in (await s.execute(select(AlertRow))).scalars()},
                "llm": {c.id: c.request_redacted for c in (await s.execute(select(LLMCallRow))).scalars()},
                "audit": [
                    (a.actor, a.action, a.details) for a in (await s.execute(select(AuditRow))).scalars()
                ],
            }
    finally:
        await dbsession.dispose_engine()


def _run(*args: str) -> str:
    result = CliRunner().invoke(cli.app, ["data", *args])
    assert result.exit_code == 0, result.output
    return result.output


def test_purge_by_ip_is_dry_run_by_default_then_scrubs_every_table(settings: Settings) -> None:
    ids = asyncio.run(_seed())
    out = _run("purge", "--ip", SUBJECT)
    assert "dry run" in out and "events=2" in out and "llm_calls=2" in out
    assert len(asyncio.run(_state())["events"]) == 3  # nothing deleted yet

    out = _run("purge", "--ip", SUBJECT, "--yes")
    assert "purged: events=2, actor_sessions=1, deception_trips=1, alerts=1, llm_calls=2" in out
    st = asyncio.run(_state())
    assert st["events"] == {ids["other"]} and st["sessions"] == {"sess-other"} and st["trips"] == set()
    assert st["alert_details"] == {"alert-subj": {"purged": True}, "alert-other": {"excerpt": PII}}
    assert st["llm"] == {
        "llm-text": None,
        "llm-related": None,
        "llm-other": f"evidence: {NEIGHBOUR} sent x=1",
    }
    actions = [(a, act) for a, act, _ in st["audit"]]
    assert actions == [("cli", "data.purge.dry_run"), ("cli", "data.purge")]
    assert st["audit"][1][2]["counts"]["events"] == 2
    assert SUBJECT not in json.dumps(st["audit"])  # #236: the audit log keeps no plaintext subject


def test_purge_by_session_and_before(settings: Settings) -> None:
    ids = asyncio.run(_seed())
    _run("purge", "--session", "sess-subj", "--before", (utcnow() - timedelta(days=1)).isoformat(), "--yes")
    st = asyncio.run(_state())
    assert st["events"] == {ids["recent"], ids["other"]}  # only the old event of that session
    assert st["trips"] == set()  # trip of the purged event


def test_export_by_ip_writes_private_jsonl(settings: Settings, tmp_path: Path) -> None:
    asyncio.run(_seed())
    out = tmp_path / "subject.jsonl"
    result = CliRunner().invoke(cli.app, ["data", "export", "--ip", SUBJECT, "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    records = [json.loads(line) for line in out.read_text().splitlines()]
    tables = sorted({r["table"] for r in records})
    assert tables == ["actor_sessions", "alerts", "deception_trips", "events", "llm_calls"]
    assert sum(r["table"] == "events" for r in records) == 2
    assert PII in out.read_text() and NEIGHBOUR not in out.read_text()
    assert asyncio.run(_state())["audit"][-1][1] == "data.export"


def test_selector_validation(settings: Settings) -> None:
    for args in ([], ["--ip", "not-an-ip"], ["--before", "yesterday"]):
        result = CliRunner().invoke(cli.app, ["data", "purge", *args])
        assert result.exit_code != 0, args


# -- audit log: keyed hash instead of the plaintext subject (#236) --------------------------------------------


def _audit_rows() -> list[tuple[str, dict[str, Any]]]:
    return [(action, details) for _a, action, details in asyncio.run(_state())["audit"]]


def _key_hmac(kind: str, canonical: str, settings: Settings) -> str:
    key = bytes.fromhex((Path(settings.server.data_dir) / "audit-subject.key").read_text().strip())
    return subject_hmac(key, kind, canonical)  # type: ignore[arg-type]


def test_audit_details_hold_hmac_not_subject_for_purge_dry_run_and_export(
    settings: Settings, tmp_path: Path
) -> None:
    asyncio.run(_seed())
    out = tmp_path / f"{SUBJECT}.jsonl"
    _run("purge", "--ip", SUBJECT, "--session", "sess-subj")  # dry run
    _run("purge", "--ip", SUBJECT, "--session", "sess-subj", "--yes")
    result = CliRunner().invoke(cli.app, ["data", "export", "--ip", SUBJECT, "--out", str(out)])
    assert result.exit_code == 0, result.output
    rows = _audit_rows()
    assert [a for a, _ in rows] == ["data.purge.dry_run", "data.purge", "data.export"]
    blob = json.dumps(rows)
    assert SUBJECT not in blob and "sess-subj" not in blob and SUBJECT in out.name and out.name not in blob
    ip_hash = _key_hmac("ip", SUBJECT, settings)
    session_hash = _key_hmac("session", "sess-subj", settings)
    for action, details in rows[:2]:
        assert details["selector"]["subject"] == [
            {"kind": "ip", "hmac": ip_hash},
            {"kind": "session", "hmac": session_hash},
        ], action
        assert details["out"] == "stdout"
    assert rows[2][1]["selector"]["subject"] == [{"kind": "ip", "hmac": ip_hash}]
    assert rows[2][1]["out"] == "file" and len(ip_hash) == 32
    assert rows[1][1]["counts"]["events"] == 2  # counts stay readable


def test_same_subject_same_hash_and_spellings_are_canonical(settings: Settings) -> None:
    key = bytes.fromhex("ab" * 32)
    assert canonical_ip("::ffff:198.51.100.1") == canonical_ip("198.51.100.1") == SUBJECT
    assert (
        canonical_ip("2001:0DB8:0000:0000:0000:0000:0000:0001")
        == canonical_ip("2001:db8::1")
        == "2001:db8::1"
    )
    assert canonical_ip("fe80::1%eth0") == "fe80::1"
    assert (
        canonical_cidr("198.51.100.77/24") == canonical_cidr("::ffff:198.51.100.0/120") == "198.51.100.0/24"
    )
    assert subject_hmac(key, "ip", SUBJECT) == subject_hmac(key, "ip", canonical_ip("::ffff:198.51.100.1"))
    assert subject_hmac(key, "ip", SUBJECT) != subject_hmac(bytes(32), "ip", SUBJECT)  # keyed
    assert subject_hmac(key, "ip", SUBJECT) != subject_hmac(key, "session", SUBJECT)  # kinds are separated
    asyncio.run(_seed())
    _run("purge", "--ip", "::ffff:198.51.100.1")
    _run("export", "--ip", SUBJECT)
    (_, a), (_, b) = _audit_rows()
    assert a["selector"]["subject"] == b["selector"]["subject"]


def test_key_file_is_created_private_once_and_reused(settings: Settings) -> None:
    path = Path(settings.server.data_dir) / "audit-subject.key"
    assert not path.exists()
    asyncio.run(_seed())
    _run("purge", "--ip", SUBJECT)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    first = path.read_text()
    assert len(bytes.fromhex(first.strip())) == 32
    _run("export", "--ip", SUBJECT)
    assert path.read_text() == first
    rows = _audit_rows()
    assert rows[0][1]["selector"] == rows[1][1]["selector"]  # same key -> same hash
    assert first.strip() not in json.dumps(rows)


def test_broken_key_file_refuses_to_run(settings: Settings) -> None:
    asyncio.run(_seed())
    path = Path(settings.server.data_dir) / "audit-subject.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("not hex\n")
    result = CliRunner().invoke(cli.app, ["data", "purge", "--ip", SUBJECT, "--yes"])
    assert result.exit_code == 1 and "audit-subject.key" in result.output
    assert len(asyncio.run(_state())["events"]) == 3 and _audit_rows() == []  # nothing purged, nothing logged


def test_audit_lookup_finds_runs_without_the_log_storing_the_subject(settings: Settings) -> None:
    asyncio.run(_seed())
    _run("purge", "--ip", SUBJECT, "--yes")
    _run("export", "--session", "sess-other")
    out = _run("audit-lookup", "--ip", "::ffff:198.51.100.1")
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert len(lines) == 1 and "data.purge" in lines[0] and "events=2" in lines[0]
    assert SUBJECT not in out and "plaintext" not in out
    assert "data.export" in _run("audit-lookup", "--session", "sess-other")
    assert "no matching" in _run("audit-lookup", "--ip", NEIGHBOUR)
    assert "no matching" in _run("audit-lookup", "--cidr", "198.51.100.0/24")  # a CIDR is looked up as itself
    for args in ([], ["--ip", SUBJECT, "--session", "x"], ["--ip", "nope"]):
        assert CliRunner().invoke(cli.app, ["data", "audit-lookup", *args]).exit_code != 0, args


def test_audit_lookup_without_key_file_says_so_and_does_not_create_it(settings: Settings) -> None:
    path = Path(settings.server.data_dir) / "audit-subject.key"
    result = CliRunner().invoke(cli.app, ["data", "audit-lookup", "--ip", SUBJECT])
    assert result.exit_code == 0 and "no matching" in result.output and "audit-subject.key" in result.output
    assert not path.exists()


def test_audit_lookup_still_finds_entries_written_before_236(settings: Settings) -> None:
    asyncio.run(_seed())

    async def legacy() -> None:
        dbsession.init_engine()
        try:
            async with dbsession.session_scope() as s:
                s.add(
                    AuditRow(
                        id="legacy-1", created_at=utcnow(), actor="cli", action="data.purge", target=None,
                        details={"selector": {"ip": SUBJECT}, "counts": {"events": 4}, "out": None},
                    )
                )  # fmt: skip
        finally:
            await dbsession.dispose_engine()

    asyncio.run(legacy())
    out = _run("audit-lookup", "--ip", SUBJECT)
    assert "events=4" in out and "plaintext entry from before" in out
    rows = _audit_rows()
    assert rows[0][1]["selector"]["ip"] == SUBJECT  # the audit log is not rewritten
