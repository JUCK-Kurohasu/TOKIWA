"""``tokiwa data purge|export`` beyond telemetry: incidents, alert text, Copilot, access log, CIDR (#236 decision 2)."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from sqlalchemy import select
from typer.testing import CliRunner

from tokiwa import cli
from tokiwa.config import Settings
from tokiwa.data_scrub import MAX_SEGMENT, REPLACEMENT, SubjectMatcher
from tokiwa.data_subject import parse_cidr, parse_ip
from tokiwa.db import session as dbsession
from tokiwa.db.models.access import AccessLogRow
from tokiwa.db.models.core import AuditRow
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.llm import CopilotConversationRow, CopilotMessageRow, LLMCallRow
from tokiwa.db.models.telemetry import EventRow
from tokiwa.util import utcnow

S = "10.0.0.1"
NEIGH = "10.0.0.10"  # shares the string prefix "10.0.0.1" with S
OTHER = "192.0.2.77"
P = REPLACEMENT


def _m(ip: str | None = None, cidr: str | None = None, session: str | None = None) -> SubjectMatcher:
    return SubjectMatcher(
        ip=parse_ip(ip) if ip else None, net=parse_cidr(cidr) if cidr else None, session_id=session
    )


# -- the matcher ----------------------------------------------------------------------------------------------


def test_matcher_replaces_the_address_not_its_prefix_neighbours() -> None:
    text = f"{S} then {NEIGH}, {S}. ({S}) ip:{S} {S}:8080 host:{S} 110.0.0.1 10.0.0.1.5 v{S} x{S}"
    out, n = _m(S).scrub_text(text)
    assert out == f"{P} then {NEIGH}, {P}. ({P}) ip:{P} {P}:8080 host:{P} 110.0.0.1 10.0.0.1.5 v{S} x{S}"
    assert n == 6
    assert _m(S).scrub_text(f"only {NEIGH} and 10.0.0.100 and 10.0.0.11")[1] == 0


def test_matcher_ipv6_spellings_and_ipv4_mapped() -> None:
    m = _m("2001:db8::1")
    for spelling in (
        "2001:db8::1",
        "2001:0db8:0000:0000:0000:0000:0000:0001",
        "2001:DB8::1",
        "[2001:db8::1]:443",
        "addr=2001:db8:0:0:0:0:0:1.",
    ):
        assert m.scrub_text(f"from {spelling} end")[1] == 1, spelling
    assert m.scrub_text("from 2001:db8::10 and 2001:db8::11 end")[1] == 0
    v4 = _m(S)
    assert v4.scrub_text("a ::ffff:10.0.0.1 b ::ffff:a00:1 c")[1] == 2
    assert (
        _m("::ffff:10.0.0.1").scrub_text(f"x {S} ::ffff:10.0.0.1")[1] == 2
    )  # a mapped subject is the IPv4 address


def test_matcher_cidr_replaces_only_inside_the_network() -> None:
    m = _m(cidr="10.0.0.0/28")
    out, n = m.scrub_text("10.0.0.1 10.0.0.15 10.0.0.16 10.0.1.1 2001:db8::1")
    assert out == f"{P} {P} 10.0.0.16 10.0.1.1 2001:db8::1" and n == 2
    assert _m(cidr="2001:db8::/32").scrub_text("2001:db8:ffff::5 2001:db9::1")[1] == 1


def test_matcher_session_id_is_an_exact_token() -> None:
    m = _m(session="sess-1")
    out, n = m.scrub_text("sess-1 sess-10 xsess-1 sess-1-b 'sess-1' sess-1.")
    assert out == f"{P} sess-10 xsess-1 sess-1-b '{P}' {P}." and n == 3


def test_matcher_known_limits_are_not_found() -> None:
    m = _m(S)
    assert m.scrub_text("hex 0x0A000001 int 167772161 octal 012.0.0.1 enc 10%2E0%2E0%2E1")[1] == 0
    out, n = _m("fe80::1").scrub_text("fe80::1%eth0")
    assert n == 1 and out == f"{P}%eth0"  # the zone id stays (documented)


def test_matcher_json_entries_and_bounded_input() -> None:
    m = _m(S)
    new, n = m.scrub_entries([S, NEIGH, f"peer {S}"])
    assert new == [NEIGH, f"peer {P}"] and n == 2
    new, n = m.scrub_entries({"ip": S, "path": "/a", "note": f"saw {S}"})
    assert new == {"path": "/a", "note": f"saw {P}"} and n == 2
    obj = {"a": [{"b": f"x {S}"}, 3, None], "c": "clean"}
    new, n = m.scrub_json(obj)
    assert new == {"a": [{"b": f"x {P}"}, 3, None], "c": "clean"} and n == 1
    assert obj["a"][0]["b"] == f"x {S}"  # the input is not modified
    same, n = m.scrub_json({"k": "v"})
    assert n == 0 and same == {"k": "v"}
    # A field larger than one segment is scanned in full; adversarial runs stay fast.
    big = (
        ("word " * (MAX_SEGMENT // 5 + 50))
        + S
        + " tail "
        + ("a:" * 50_000)
        + ("." * 50_000)
        + ("f" * 100_000)
    )
    t0 = time.monotonic()
    out, n = m.scrub_text(big)
    assert n == 1 and S not in out and time.monotonic() - t0 < 5
    assert m.count_text("1." * 100_000) == 0


# -- tables ---------------------------------------------------------------------------------------------------


def _triage(text: str) -> dict[str, Any]:
    return {
        "result": {
            "summary": text,
            "rationale": f"evidence from {text}",
            "next_steps": [f"block {text}", "review logs"],
            "recommended_actions": [{"action_type": "block_ip", "target": text, "reason": "scan"}],
        },
        "tier": "fast",
    }


def _alert(aid: str, ip: str | None, **kw: Any) -> AlertRow:
    base: dict[str, Any] = {
        "fingerprint": aid, "rule_id": "r", "detector": "d", "title": "t", "severity": "high",
        "category": "web_attack", "source_ip": ip, "details": {}, "entities": {},
    }  # fmt: skip
    base.update(kw)
    return AlertRow(id=aid, **base)


async def _seed() -> None:
    dbsession.init_engine()
    try:
        await dbsession.create_all()
        now = utcnow()
        async with dbsession.session_scope() as s:
            s.add(
                IncidentRow(
                    id="inc-subj", title=f"Scan from {S}", summary=f"{S} probed; {NEIGH} was also seen",
                    severity="high", category="recon", source_ips=[S, NEIGH, OTHER], triage=_triage(S),
                    tags=["recon", f"ip:{S}"],
                )
            )  # fmt: skip
            s.add(
                IncidentRow(
                    id="inc-other", title=f"Scan from {NEIGH}", summary="nothing", severity="low",
                    category="recon", source_ips=[NEIGH], triage=_triage(NEIGH),
                )
            )  # fmt: skip
            s.add(
                _alert(
                    "al-subj", S, title=f"SQLi from {S}", description=f"{S} sent a payload",
                    entities={"ip": S, "path": "/login", "peer": f"{S}:443"}, details={"excerpt": "secret=1"},
                    triage={"result": _triage(S)["result"], "tier": "fast"}, tags=["x"],
                )
            )  # fmt: skip
            s.add(  # not about the subject by source_ip, but mentions it in text
                _alert("al-text", OTHER, title=f"Related to {S}", entities={"ip": OTHER}, details={"note": S})
            )
            s.add(
                _alert("al-neigh", NEIGH, title=f"From {NEIGH}", entities={"ip": NEIGH}, details={"k": "v"})
            )
            s.add(
                CopilotConversationRow(id="cv-subj", owner="admin", title=f"What is {S}?", context={"ip": S})
            )
            s.add(CopilotConversationRow(id="cv-other", owner="admin", title=f"What is {NEIGH}?", context={}))
            s.add(
                CopilotMessageRow(
                    id="cm-subj", conversation_id="cv-subj", role="assistant", content=f"{S} looks like a scanner",
                    blocks=[{"type": "tool_result", "content": json.dumps({"source_ip": S, "n": 3})}],
                )
            )  # fmt: skip
            s.add(
                CopilotMessageRow(
                    id="cm-other", conversation_id="cv-other", role="user", content=f"{NEIGH} and 10.0.0.100",
                    blocks=[],
                )
            )  # fmt: skip
            s.add(
                AccessLogRow(
                    id="ac-subj", actor="admin", route="events.list", filters={"source_ip": S, "limit": 50},
                    created_at=now, last_at=now,
                )
            )  # fmt: skip
            s.add(
                AccessLogRow(
                    id="ac-sess", actor="admin", route="sessions.get", target="sess-subj", filters={},
                    created_at=now, last_at=now,
                )
            )  # fmt: skip
            s.add(
                AccessLogRow(
                    id="ac-other", actor="admin", route="events.list", filters={"source_ip": NEIGH},
                    created_at=now, last_at=now,
                )
            )  # fmt: skip
    finally:
        await dbsession.dispose_engine()


async def _snapshot() -> dict[str, Any]:
    dbsession.init_engine()
    try:
        async with dbsession.session_scope() as s:
            snap: dict[str, Any] = {}
            for name, model, cols in (
                ("incidents", IncidentRow, ["title", "summary", "source_ips", "triage", "tags"]),
                (
                    "alerts",
                    AlertRow,
                    ["source_ip", "title", "description", "entities", "details", "triage", "tags"],
                ),
                ("conversations", CopilotConversationRow, ["title", "context"]),
                ("messages", CopilotMessageRow, ["content", "blocks"]),
                ("access", AccessLogRow, ["target", "filters"]),
            ):
                rows = (await s.execute(select(model))).scalars()
                snap[name] = {r.id: {c: getattr(r, c) for c in cols} for r in rows}
            snap["llm"] = {r.id: r.request_redacted for r in (await s.execute(select(LLMCallRow))).scalars()}
            snap["events"] = len((await s.execute(select(EventRow.id))).scalars().all())
            snap["audit"] = [(a.action, a.details) for a in (await s.execute(select(AuditRow))).scalars()]
            return snap
    finally:
        await dbsession.dispose_engine()


def _run(*args: str) -> str:
    result = CliRunner().invoke(cli.app, ["data", *args])
    assert result.exit_code == 0, result.output
    return result.output


def test_dry_run_reports_counts_per_table_and_field_and_changes_nothing(settings: Settings) -> None:
    asyncio.run(_seed())
    before = asyncio.run(_snapshot())
    out = _run("purge", "--ip", S)
    assert "dry run" in out
    assert "alerts=2" in out and "incidents=1" in out and "copilot_conversations=1" in out
    assert "copilot_messages=1" in out and "access_log=1" in out
    for fld in (
        "incidents.source_ips=1", "incidents.title=1", "incidents.summary=1", "incidents.triage=",
        "alerts.source_ip=1", "alerts.title=2", "alerts.entities=", "copilot_messages.blocks=1",
        "access_log.filters=1",
    ):  # fmt: skip
        assert fld in out, fld
    after = asyncio.run(_snapshot())
    assert {k: v for k, v in after.items() if k != "audit"} == {
        k: v for k, v in before.items() if k != "audit"
    }
    assert [a for a, _ in after["audit"]] == ["data.purge.dry_run"]
    assert after["audit"][0][1]["fields"]["incidents.source_ips"] == 1


def test_purge_by_ip_scrubs_every_new_table_and_leaves_neighbours(settings: Settings) -> None:
    asyncio.run(_seed())
    _run("purge", "--ip", S, "--yes")
    st = asyncio.run(_snapshot())

    inc = st["incidents"]["inc-subj"]
    assert inc["source_ips"] == [NEIGH, OTHER]  # entry removed, others kept
    assert inc["title"] == f"Scan from {P}" and inc["summary"] == f"{P} probed; {NEIGH} was also seen"
    blob = json.dumps(inc["triage"])
    assert S not in blob.replace(NEIGH, "") and P in blob
    assert inc["triage"]["result"]["recommended_actions"][0]["target"] == P
    assert inc["tags"] == ["recon", f"ip:{P}"]
    assert st["incidents"]["inc-other"]["source_ips"] == [NEIGH]
    assert st["incidents"]["inc-other"]["title"] == f"Scan from {NEIGH}"
    assert NEIGH in json.dumps(st["incidents"]["inc-other"]["triage"])

    al = st["alerts"]["al-subj"]
    assert al["source_ip"] is None and al["details"] == {"purged": True}
    assert al["title"] == f"SQLi from {P}" and al["description"] == f"{P} sent a payload"
    assert al["entities"] == {"path": "/login", "peer": f"{P}:443"}  # entry that *was* the subject is gone
    assert S not in json.dumps(al["triage"])
    text_only = st["alerts"]["al-text"]
    assert text_only["source_ip"] == OTHER and text_only["title"] == f"Related to {P}"
    assert text_only["details"] == {"note": P} and text_only["entities"] == {"ip": OTHER}
    assert st["alerts"]["al-neigh"] == {
        "source_ip": NEIGH, "title": f"From {NEIGH}", "description": "", "entities": {"ip": NEIGH},
        "details": {"k": "v"}, "triage": None, "tags": [],
    }  # fmt: skip

    assert st["conversations"]["cv-subj"] == {"title": f"What is {P}?", "context": {"ip": P}}
    assert st["conversations"]["cv-other"]["title"] == f"What is {NEIGH}?"
    msg = st["messages"]["cm-subj"]
    assert msg["content"] == f"{P} looks like a scanner" and S not in json.dumps(msg["blocks"])
    assert st["messages"]["cm-other"]["content"] == f"{NEIGH} and 10.0.0.100"

    assert st["access"]["ac-subj"]["filters"] == {"source_ip": P, "limit": 50}
    assert st["access"]["ac-other"]["filters"] == {"source_ip": NEIGH}
    audit = json.dumps(st["audit"])
    assert S not in audit.replace(NEIGH, "")  # only hashes (the neighbour is not in the audit either)
    # Idempotent: nothing is left to find.
    assert "incidents=0" in _run("purge", "--ip", S)


def test_purge_by_session_replaces_the_session_id_and_the_access_target(settings: Settings) -> None:
    asyncio.run(_seed())
    _run("purge", "--session", "sess-subj", "--yes")
    st = asyncio.run(_snapshot())
    assert st["access"]["ac-sess"]["target"] == P
    assert st["access"]["ac-subj"]["filters"] == {"source_ip": S, "limit": 50}  # a session purge keeps the IP
    assert st["incidents"]["inc-subj"]["source_ips"] == [S, NEIGH, OTHER]


def test_purge_by_cidr_covers_only_the_network(settings: Settings) -> None:
    asyncio.run(_seed())
    out = _run("purge", "--cidr", "10.0.0.0/30", "--yes")  # contains .1, not .10
    assert "incidents=1" in out and "alerts=2" in out
    st = asyncio.run(_snapshot())
    assert st["incidents"]["inc-subj"]["source_ips"] == [NEIGH, OTHER]
    assert st["incidents"]["inc-other"]["source_ips"] == [NEIGH]
    assert st["alerts"]["al-neigh"]["source_ip"] == NEIGH
    wide = _run("purge", "--cidr", "10.0.0.0/24", "--yes")
    assert "incidents=2" in wide
    st = asyncio.run(_snapshot())
    assert (
        st["incidents"]["inc-subj"]["source_ips"] == [OTHER]
        and st["incidents"]["inc-other"]["source_ips"] == []
    )
    assert st["alerts"]["al-neigh"]["source_ip"] is None


def test_cidr_matches_stored_events_in_any_spelling(settings: Settings) -> None:
    from tokiwa.pipeline.store import store_events
    from tokiwa.schemas.events import Endpoint, Event, EventKind, HttpInfo

    def ev(ip: str) -> Event:
        return Event(
            timestamp=utcnow(), kind=EventKind.HTTP, dataset="gate.http", source=Endpoint(ip=ip),
            http=HttpInfo(method="GET", path="/"),
        )  # fmt: skip

    async def go() -> None:
        dbsession.init_engine()
        try:
            await dbsession.create_all()
            async with dbsession.session_scope() as s:
                await store_events(s, [ev("10.0.0.5"), ev("::ffff:10.0.0.6"), ev("10.0.1.5")])
        finally:
            await dbsession.dispose_engine()

    asyncio.run(go())
    out = _run("purge", "--cidr", "10.0.0.0/24", "--yes")
    assert "events=2" in out
    assert asyncio.run(_snapshot())["events"] == 1


def test_ip_and_cidr_are_alternatives(settings: Settings) -> None:
    result = CliRunner().invoke(cli.app, ["data", "purge", "--ip", S, "--cidr", "10.0.0.0/24"])
    assert result.exit_code != 0
    assert CliRunner().invoke(cli.app, ["data", "purge", "--cidr", "nope"]).exit_code != 0


def test_before_only_leaves_the_text_tables_alone(settings: Settings) -> None:
    asyncio.run(_seed())
    out = _run("purge", "--before", "2999-01-01", "--yes")
    assert "incidents=0" in out and "copilot_messages=0" in out and "access_log=0" in out
    assert asyncio.run(_snapshot())["incidents"]["inc-subj"]["source_ips"] == [S, NEIGH, OTHER]


def test_export_lists_exactly_what_purge_would_change(settings: Settings, tmp_path: Path) -> None:
    asyncio.run(_seed())
    dry = _run("purge", "--ip", S)
    out = tmp_path / "subject.jsonl"
    result = CliRunner().invoke(cli.app, ["data", "export", "--ip", S, "--out", str(out)])
    assert result.exit_code == 0, result.output
    records = [json.loads(line) for line in out.read_text().splitlines()]
    by_table: dict[str, set[str]] = {}
    for r in records:
        by_table.setdefault(r["table"], set()).add(r["row"]["id"])
    assert by_table["incidents"] == {"inc-subj"}
    assert by_table["alerts"] == {"al-subj", "al-text"}
    assert by_table["copilot_conversations"] == {"cv-subj"} and by_table["copilot_messages"] == {"cm-subj"}
    assert by_table["access_log"] == {"ac-subj"}
    for name in ("incidents", "alerts", "copilot_messages", "access_log", "copilot_conversations"):
        assert f"{name}={len(by_table[name])}" in dry, name
    inc = next(r for r in records if r["table"] == "incidents")["row"]
    assert inc["fields"]["source_ips"] == [S, NEIGH, OTHER]
    assert S in json.dumps(inc["fields"])  # export shows the original values
    blob = out.read_text()
    assert "inc-other" not in blob and "cm-other" not in blob and "ac-other" not in blob
    assert (
        asyncio.run(_snapshot())["incidents"]["inc-subj"]["title"] == f"Scan from {S}"
    )  # export changes nothing
    audit = asyncio.run(_snapshot())["audit"]
    assert [a for a, _ in audit] == ["data.purge.dry_run", "data.export"]
    assert S not in json.dumps(audit)


def test_llm_calls_are_found_in_other_spellings_too(settings: Settings) -> None:
    async def seed() -> None:
        dbsession.init_engine()
        try:
            await dbsession.create_all()
            async with dbsession.session_scope() as s:
                for cid, text in (
                    ("l-mapped", f"peer ::ffff:{S} sent"),
                    ("l-port", f"peer {S}:8080 sent"),
                    ("l-neigh", f"peer {NEIGH} sent"),
                ):
                    s.add(
                        LLMCallRow(
                            id=cid, created_at=utcnow(), provider="mock", model="m", tier="fast", purpose="triage",
                            prompt_version="v", status="ok", input_tokens=1, output_tokens=1, cache_read_tokens=0,
                            cache_write_tokens=0, web_search_requests=0, cost_usd=0.0, latency_ms=1.0, related={},
                            request_redacted=text, response_text="ok",
                        )
                    )  # fmt: skip
        finally:
            await dbsession.dispose_engine()

    asyncio.run(seed())
    assert "llm_calls=2" in _run("purge", "--ip", S, "--yes")
    st = asyncio.run(_snapshot())["llm"]
    assert st == {"l-mapped": None, "l-port": None, "l-neigh": f"peer {NEIGH} sent"}
