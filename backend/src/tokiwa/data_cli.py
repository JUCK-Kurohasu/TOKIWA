"""``tokiwa data purge|export|audit-lookup`` -- subject-level deletion / export of stored telemetry (#158, #236).

Why a CLI and not an API: it runs on the server host with direct DB access (admin-equivalent), works without a
logged-in admin, and is the tool for "delete / disclose everything about IP x" requests or for removing customer
data ingested by mistake. Every run (including dry runs and exports) is written to the audit log as actor ``cli``.

The audit entry does **not** contain the subject (#236): ``selector.subject`` holds the kind (``ip`` / ``cidr`` /
``session``) and ``HMAC-SHA256(audit-subject.key, "<kind>:<canonical value>")`` truncated to 32 hex digits
(:mod:`tokiwa.data_subject`), plus the counts. ``tokiwa data audit-lookup --ip X`` hashes X and lists the entries, so
"was X purged, and when" can be answered without the log storing X. Entries written before #236 keep their plaintext
(the audit log is an integrity record and is never rewritten; ``retention.audit_days`` ages them out). The ``--out``
path is not recorded either (it often names the subject); only ``out: file|stdout`` is.

Selectors: ``--ip`` (source IP; IPv4-mapped / expanded IPv6 spellings are the same address) **or** ``--cidr``
(a network), ``--session`` (actor session id), ``--before`` (older than). They combine with AND for the structured
tables; the free-text scrub below replaces every subject that was given (IP / network and session id).
What is covered, per table:

==================  =====================================================  =========================================
table               matched by                                             purge does
==================  =====================================================  =========================================
events              source_ip / session_id / timestamp                     delete rows
actor_sessions      source_ip / id / last_seen                             delete rows
deception_trips     source_ip / event_id of matched events / timestamp     delete rows
alerts              source_ip (IP / CIDR), or the subject in title /       source_ip -> NULL, ``details`` cleared
                    description / entities / triage / tags / details       when matched by source_ip, entities entry
                                                                           removed, other text replaced by
                                                                           ``[purged]`` (row kept: incidents and the
                                                                           audit trail refer to it)
incidents           the subject in source_ips / title / summary /          source_ips entry removed, text replaced
                    triage (LLM analysis) / tags                           by ``[purged]``, row kept
copilot_messages    the subject in content / blocks (tool results)         text replaced by ``[purged]``
copilot_conv.       the subject in title / context                         text replaced by ``[purged]``
access_log          the subject in target / filters (a viewer's filter     text replaced by ``[purged]`` (the log has
                    value or a session id read); there is no client        no client-address column, so there is
                    address column                                         nothing else of the subject in it)
llm_calls           related.alert_id of matched-by-IP alerts, the IP /     NULL ``request_redacted`` and
                    session id in the stored prompt/response, created_at   ``response_text`` (cost/usage rows kept)
==================  =====================================================  =========================================

The text tables (everything but events / actor_sessions / deception_trips) are scanned in full (restricted by
``--before`` when given) and need ``--ip`` / ``--cidr`` / ``--session``: a ``--before``-only run has no subject to
look for, so they report 0 (retention ages them out). Free text is matched by :mod:`tokiwa.data_scrub` (bounded
regex + :mod:`ipaddress`; limits are documented there). ``export`` lists the same rows (for the text tables only the
fields that contain the subject), so what it shows is what ``purge`` would change; a dry run reports the same counts
per table and per field and changes nothing.

Not covered, on purpose: ``audit_log`` (integrity record), ``response_actions`` / ``response_suppressions`` (the
record of what was blocked and who approved it; rewriting it would undo or falsify a control), ``notify_outbox``
(short-lived: ``notify.outbox_retention_days``), events in which the subject is only the *destination* (``dest_ip``) or
is mentioned in another event's payload, other columns of ``llm_calls`` (``error``), backups, and display-time
pseudonymisation of IPs (deferred to the P10 policy ADR, #236 decision 2026-12-10). ``llm_calls`` bodies are
also dropped by themselves after ``retention.llm_calls_body_days`` (default 7).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import typer
from sqlalchemy import Select, delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from tokiwa.data_scrub import SubjectMatcher
from tokiwa.data_subject import (
    HASH_LABEL,
    KEY_FILE_NAME,
    SubjectKeyError,
    SubjectKind,
    canonical_cidr,
    canonical_ip,
    canonical_subject,
    load_key,
    parse_cidr,
    parse_ip,
    subject_hmac,
)
from tokiwa.db.models.access import AccessLogRow
from tokiwa.db.models.deception import DeceptionTripRow
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.llm import CopilotConversationRow, CopilotMessageRow, LLMCallRow
from tokiwa.db.models.telemetry import ActorSessionRow, EventRow
from tokiwa.util import ensure_utc

app = typer.Typer(
    help="Subject-level data purge / export (admin, runs on the server host)", no_args_is_help=True
)

CLI_ACTOR = "cli"
_CHUNK = 500


@dataclass(frozen=True)
class Selector:
    ip: str | None = None  # canonical (see tokiwa.data_subject)
    cidr: str | None = None  # canonical network
    session_id: str | None = None
    before: datetime | None = None

    @property
    def ip_selected(self) -> bool:
        return bool(self.ip or self.cidr)

    def audit_details(self, key: bytes) -> dict[str, Any]:
        """What the audit log records about the selector: kinds + keyed hashes, never the subject itself (#236).

        ``before`` is a time bound, not a subject, so it stays readable.
        """
        subject: list[dict[str, str]] = []
        if self.ip:
            subject.append({"kind": "ip", "hmac": subject_hmac(key, "ip", self.ip)})
        if self.cidr:
            subject.append({"kind": "cidr", "hmac": subject_hmac(key, "cidr", self.cidr)})
        if self.session_id:
            subject.append({"kind": "session", "hmac": subject_hmac(key, "session", self.session_id)})
        out: dict[str, Any] = {"subject": subject, "hash": HASH_LABEL}
        if self.before:
            out["before"] = self.before.isoformat()
        return out

    def matcher(self) -> SubjectMatcher:
        """What to look for in free text / JSON (any one of the given subjects counts as a hit)."""
        return SubjectMatcher(
            ip=parse_ip(self.ip) if self.ip else None,
            net=parse_cidr(self.cidr) if self.cidr else None,
            session_id=self.session_id,
        )


def parse_selector(
    ip: str | None, session_id: str | None, before: str | None, cidr: str | None = None
) -> Selector:
    if not (ip or cidr or session_id or before):
        raise typer.BadParameter("give at least one of --ip, --cidr, --session, --before")
    if ip and cidr:
        raise typer.BadParameter("--ip and --cidr are alternatives: give one of them")
    norm_ip = norm_cidr = None
    if ip:
        try:
            norm_ip = canonical_ip(ip)
        except ValueError:
            raise typer.BadParameter(f"--ip: not an IP address: {ip!r}") from None
    if cidr:
        try:
            norm_cidr = canonical_cidr(cidr)
        except ValueError:
            raise typer.BadParameter(f"--cidr: not a network (e.g. 203.0.113.0/24): {cidr!r}") from None
    when = None
    if before:
        try:
            when = ensure_utc(datetime.fromisoformat(before))
        except ValueError:
            raise typer.BadParameter(
                "--before: use ISO 8601, e.g. 2026-11-01 or 2026-11-01T00:00:00Z"
            ) from None
    return Selector(
        ip=norm_ip, cidr=norm_cidr, session_id=session_id.strip() if session_id else None, before=when
    )


def ip_spellings(ip: str) -> list[str]:
    """The ways a canonical address may be stored in a ``source_ip`` column (exact match, so the index is used)."""
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv4Address):
        n = int(addr)
        mapped = ipaddress.IPv6Address((0xFFFF << 32) | n)
        return list(
            dict.fromkeys(
                [
                    ip,
                    f"::ffff:{ip}",
                    f"::ffff:{n >> 16:x}:{n & 0xFFFF:x}",
                    mapped.exploded,
                    mapped.exploded.upper(),
                ]
            )
        )
    return list(dict.fromkeys([ip, addr.exploded, addr.exploded.upper(), ip.upper()]))


def _chunks(ids: list[str]) -> Iterator[list[str]]:
    for i in range(0, len(ids), _CHUNK):
        yield ids[i : i + _CHUNK]


def _ip_groups(ips: list[str] | None) -> list[list[str] | None]:
    """``[None]`` (no address condition) or the addresses split into chunks the database accepts as ``IN (...)``."""
    if ips is None:
        return [None]
    return list(_chunks(ips))


def _events_stmt(sel: Selector, ips: list[str] | None) -> Select[EventRow]:
    stmt = select(EventRow)
    if ips is not None:
        stmt = stmt.where(EventRow.source_ip.in_(ips))
    if sel.session_id:
        stmt = stmt.where(EventRow.session_id == sel.session_id)
    if sel.before:
        stmt = stmt.where(EventRow.timestamp < sel.before)
    return stmt


def _sessions_stmt(sel: Selector, ips: list[str] | None) -> Select[ActorSessionRow]:
    stmt = select(ActorSessionRow)
    if ips is not None:
        stmt = stmt.where(ActorSessionRow.source_ip.in_(ips))
    if sel.session_id:
        stmt = stmt.where(ActorSessionRow.id == sel.session_id)
    if sel.before:
        stmt = stmt.where(ActorSessionRow.last_seen < sel.before)
    return stmt


@dataclass
class RowPlan:
    """What purge does to one row of a text table, worked out read-only (so a dry run and an export see the same)."""

    id: str
    set: dict[str, Any] = field(default_factory=dict)  # column -> new value (purge)
    found: dict[str, Any] = field(default_factory=dict)  # field -> original value (export)
    hits: dict[str, int] = field(
        default_factory=dict
    )  # "table.field" -> occurrences replaced / entries removed
    by_source_ip: bool = False  # alerts: the alert's own source_ip is the subject


PLAN_TABLES = ("incidents", "copilot_conversations", "copilot_messages", "access_log")
_PLAN_MODELS: dict[str, Any] = {
    "incidents": IncidentRow,
    "alerts": AlertRow,
    "copilot_conversations": CopilotConversationRow,
    "copilot_messages": CopilotMessageRow,
    "access_log": AccessLogRow,
}


@dataclass
class Matches:
    event_ids: list[str]
    session_ids: list[str]
    trip_ids: list[str]
    alert_ids: list[str]
    llm_call_ids: list[str]
    plans: dict[str, list[RowPlan]] = field(default_factory=dict)  # PLAN_TABLES + "alerts"

    def counts(self) -> dict[str, int]:
        """Rows per table (the first five keys are the pre-#236 ones, kept in order)."""
        return {
            "events": len(self.event_ids),
            "actor_sessions": len(self.session_ids),
            "deception_trips": len(self.trip_ids),
            "alerts": len(self.alert_ids),
            "llm_calls": len(self.llm_call_ids),
            **{t: len(self.plans.get(t, [])) for t in PLAN_TABLES},
        }

    def field_counts(self) -> dict[str, int]:
        """Occurrences replaced / entries removed per ``table.field`` of the text tables (dry run: what would be)."""
        out: dict[str, int] = {}
        for plans in self.plans.values():
            for p in plans:
                for k, v in p.hits.items():
                    out[k] = out.get(k, 0) + v
        return dict(sorted(out.items()))


def _apply_text(
    plan: RowPlan, table: str, name: str, value: str | None, m: SubjectMatcher, max_len: int | None
) -> None:
    if not value:
        return
    new, n = m.scrub_text(value, max_len)
    if n:
        plan.set[name], plan.found[name], plan.hits[f"{table}.{name}"] = new, value, n


def _apply_json(
    plan: RowPlan, table: str, name: str, value: Any, m: SubjectMatcher, *, entries: bool = False
) -> None:
    if not value:
        return
    new, n = m.scrub_entries(value) if entries else m.scrub_json(value)
    if n:
        plan.set[name], plan.found[name], plan.hits[f"{table}.{name}"] = new, value, n


async def _scan(
    session: AsyncSession,
    model: Any,
    columns: list[Any],
    time_col: Any,
    sel: Selector,
    plan_row: Callable[[Any], RowPlan],
) -> list[RowPlan]:
    """Stream ``columns`` of every row (older than ``--before`` when given) and collect the plans of rows that change.

    Full scan: the subject is searched inside text / JSON, which SQL cannot do portably (SQLite vs PostgreSQL JSON /
    LIKE semantics, several spellings of one address). Nothing is loaded as an ORM object, so nothing can be flushed.
    """
    stmt = select(model.id, *columns)
    if sel.before:
        stmt = stmt.where(time_col < sel.before)
    plans: list[RowPlan] = []
    async for row in await session.stream(stmt):
        plan = plan_row(row)
        if plan.hits:
            plans.append(plan)
    return plans


async def _plan_text_tables(
    session: AsyncSession, sel: Selector, m: SubjectMatcher
) -> dict[str, list[RowPlan]]:
    plans: dict[str, list[RowPlan]] = {t: [] for t in (*PLAN_TABLES, "alerts")}
    if not m.active:
        return plans

    def incident(row: Any) -> RowPlan:
        p = RowPlan(row.id)
        _apply_text(p, "incidents", "title", row.title, m, 512)
        _apply_text(p, "incidents", "summary", row.summary, m, None)
        _apply_json(p, "incidents", "source_ips", row.source_ips, m, entries=True)
        _apply_json(p, "incidents", "triage", row.triage, m)
        _apply_json(p, "incidents", "tags", row.tags, m)
        return p

    def alert(row: Any) -> RowPlan:
        p = RowPlan(row.id)
        if sel.ip_selected and row.source_ip:
            try:
                p.by_source_ip = m.ip_matches(parse_ip(row.source_ip))
            except ValueError:
                p.by_source_ip = False
        if p.by_source_ip:  # the alert is about the subject: its structured fields lose it (the row stays)
            p.set["source_ip"], p.found["source_ip"], p.hits["alerts.source_ip"] = None, row.source_ip, 1
            p.set["details"], p.found["details"], p.hits["alerts.details"] = {"purged": True}, row.details, 1
        else:
            _apply_json(p, "alerts", "details", row.details, m)
        _apply_text(p, "alerts", "title", row.title, m, 512)
        _apply_text(p, "alerts", "description", row.description, m, None)
        _apply_json(p, "alerts", "entities", row.entities, m, entries=True)
        _apply_json(p, "alerts", "triage", row.triage, m)
        _apply_json(p, "alerts", "tags", row.tags, m)
        return p

    def conversation(row: Any) -> RowPlan:
        p = RowPlan(row.id)
        _apply_text(p, "copilot_conversations", "title", row.title, m, 255)
        _apply_json(p, "copilot_conversations", "context", row.context, m)
        return p

    def message(row: Any) -> RowPlan:
        p = RowPlan(row.id)
        _apply_text(p, "copilot_messages", "content", row.content, m, None)
        _apply_json(p, "copilot_messages", "blocks", row.blocks, m)
        return p

    def access(row: Any) -> RowPlan:
        p = RowPlan(row.id)
        _apply_text(p, "access_log", "target", row.target, m, 256)
        _apply_json(p, "access_log", "filters", row.filters, m)
        return p

    plans["incidents"] = await _scan(
        session, IncidentRow,
        [IncidentRow.title, IncidentRow.summary, IncidentRow.source_ips, IncidentRow.triage, IncidentRow.tags],
        IncidentRow.last_seen, sel, incident,
    )  # fmt: skip
    plans["alerts"] = await _scan(
        session, AlertRow,
        [AlertRow.source_ip, AlertRow.title, AlertRow.description, AlertRow.entities, AlertRow.triage,
         AlertRow.tags, AlertRow.details],
        AlertRow.last_seen, sel, alert,
    )  # fmt: skip
    plans["copilot_conversations"] = await _scan(
        session, CopilotConversationRow, [CopilotConversationRow.title, CopilotConversationRow.context],
        CopilotConversationRow.created_at, sel, conversation,
    )  # fmt: skip
    plans["copilot_messages"] = await _scan(
        session, CopilotMessageRow, [CopilotMessageRow.content, CopilotMessageRow.blocks],
        CopilotMessageRow.created_at, sel, message,
    )  # fmt: skip
    plans["access_log"] = await _scan(
        session, AccessLogRow, [AccessLogRow.target, AccessLogRow.filters], AccessLogRow.created_at, sel, access
    )  # fmt: skip
    return plans


async def _ip_values(session: AsyncSession, sel: Selector) -> list[str] | None:
    """The ``source_ip`` strings to look for: the spellings of one address, or every stored value inside the network.

    A network cannot be compared in SQL portably, so the distinct stored values are read (the columns are indexed)
    and filtered with :mod:`ipaddress`; that also finds rows stored as IPv4-mapped IPv6.
    """
    if sel.ip:
        return ip_spellings(sel.ip)
    if not sel.cidr:
        return None
    m = sel.matcher()
    found: set[str] = set()
    for col in (EventRow.source_ip, ActorSessionRow.source_ip, DeceptionTripRow.source_ip):
        for value in (await session.execute(select(col).distinct())).scalars():
            if value and value not in found:
                try:
                    if m.ip_matches(parse_ip(value)):
                        found.add(value)
                except ValueError:
                    continue
    return sorted(found)


async def find_matches(session: AsyncSession, sel: Selector) -> Matches:
    ips = await _ip_values(session, sel)
    event_ids: list[str] = []
    session_ids: list[str] = []
    for group in _ip_groups(ips):
        event_ids += (
            await session.execute(_events_stmt(sel, group).with_only_columns(EventRow.id))
        ).scalars()
        session_ids += (
            await session.execute(_sessions_stmt(sel, group).with_only_columns(ActorSessionRow.id))
        ).scalars()
    event_ids = list(dict.fromkeys(event_ids))
    session_ids = list(dict.fromkeys(session_ids))

    trip_ids: set[str] = set()
    trips = select(DeceptionTripRow.id)
    if (ips is not None or sel.before) and not sel.session_id:
        for group in _ip_groups(ips):
            conds: list[Any] = []
            if group is not None:
                conds.append(DeceptionTripRow.source_ip.in_(group))
            if sel.before:
                conds.append(DeceptionTripRow.timestamp < sel.before)
            trip_ids.update((await session.execute(trips.where(*conds))).scalars())
    for chunk in _chunks(event_ids):  # trips whose event was matched (covers --session)
        trip_ids.update((await session.execute(trips.where(DeceptionTripRow.event_id.in_(chunk)))).scalars())

    matcher = sel.matcher()
    plans = await _plan_text_tables(session, sel, matcher)
    alert_ids = [p.id for p in plans["alerts"]]
    ip_alert_ids = {p.id for p in plans["alerts"] if p.by_source_ip}

    llm_ids: set[str] = set()
    if matcher.active or sel.before:
        stmt = select(
            LLMCallRow.id, LLMCallRow.related, LLMCallRow.request_redacted, LLMCallRow.response_text
        )
        if sel.before:
            stmt = stmt.where(LLMCallRow.created_at < sel.before)
        # Full scan of llm_calls (bounded by --before when given): the related-JSON and address checks are done in
        # Python because JSON / LIKE semantics differ between SQLite and PostgreSQL, and one address has several
        # spellings. TODO(perf): a SQL pre-filter (LIKE on the session id, or on the dotted form of an IPv4 address)
        # would skip most rows but miss the other spellings, which is the point of the matcher; revisit if
        # llm_calls bodies stop being short-lived (retention.llm_calls_body_days drops them after 7 days by default).
        async for row in await session.stream(stmt):
            cid, related, req, resp = row
            if (
                not matcher.active  # --before only
                or (related or {}).get("alert_id") in ip_alert_ids
                or ((related or {}).get("session_id") == sel.session_id and sel.session_id)
                or matcher.count_text(req)
                or matcher.count_text(resp)
            ):
                llm_ids.add(cid)
    return Matches(event_ids, session_ids, sorted(trip_ids), alert_ids, sorted(llm_ids), plans)


async def purge(session: AsyncSession, sel: Selector, m: Matches) -> None:
    for chunk in _chunks(m.event_ids):
        await session.execute(delete(EventRow).where(EventRow.id.in_(chunk)))
    for chunk in _chunks(m.session_ids):
        await session.execute(delete(ActorSessionRow).where(ActorSessionRow.id.in_(chunk)))
    for chunk in _chunks(m.trip_ids):
        await session.execute(delete(DeceptionTripRow).where(DeceptionTripRow.id.in_(chunk)))
    for chunk in _chunks(m.llm_call_ids):
        await session.execute(
            update(LLMCallRow)
            .where(LLMCallRow.id.in_(chunk))
            .values(request_redacted=None, response_text=None)
        )
    for table, plans in m.plans.items():
        model = _PLAN_MODELS[table]
        for plan in plans:
            await session.execute(
                update(model)
                .where(model.id == plan.id)
                .values(**plan.set)
                .execution_options(synchronize_session=False)
            )


def _jsonable(row: Any, columns: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for c in columns:
        v = getattr(row, c)
        out[c] = v.isoformat() if isinstance(v, datetime) else v
    return out


async def export_records(session: AsyncSession, m: Matches) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    tables: list[tuple[str, Any, list[str], list[str]]] = [
        ("events", EventRow, m.event_ids, ["id", "timestamp", "dataset", "sensor_id", "data"]),
        ("actor_sessions", ActorSessionRow, m.session_ids,
         ["id", "source_ip", "user_agent", "first_seen", "last_seen", "request_count", "ai_score", "classification"]),
        ("deception_trips", DeceptionTripRow, m.trip_ids,
         ["id", "timestamp", "asset_id", "asset_kind", "event_id", "source_ip", "trip_type", "detail"]),
        ("alerts", AlertRow, m.alert_ids,
         ["id", "first_seen", "last_seen", "title", "description", "severity", "category", "source_ip", "entities",
          "details", "triage"]),
        ("llm_calls", LLMCallRow, m.llm_call_ids,
         ["id", "created_at", "purpose", "model", "related", "request_redacted", "response_text"]),
    ]  # fmt: skip
    for name, model, ids, cols in tables:
        for chunk in _chunks(ids):
            rows = (await session.execute(select(model).where(model.id.in_(chunk)))).scalars()
            out += [{"table": name, "row": _jsonable(r, cols)} for r in rows]
    # Text tables: only the fields that contain the subject (an incident or a Copilot message also holds other
    # people's data, and the access request is about this subject).
    for name in PLAN_TABLES:
        for plan in m.plans.get(name, []):
            out.append({"table": name, "row": {"id": plan.id, "fields": plan.found}})
    return out


async def _run(sel: Selector, *, action: str, apply: bool, out: Path | None) -> dict[str, Any]:
    from tokiwa.audit import record_audit
    from tokiwa.db.session import create_all, dispose_engine, init_engine, session_scope

    key = load_key(
        create=True
    )  # before touching any data: no key (unwritable data_dir) = no purge without a record
    assert key is not None
    init_engine()
    try:
        await create_all()
        async with session_scope() as session:
            m = await find_matches(session, sel)
            result: dict[str, Any] = {"counts": m.counts(), "fields": m.field_counts()}
            if action == "purge" and apply:
                await purge(session, sel, m)
            if action == "export":
                records = await export_records(session, m)
                result["records"] = records
            await record_audit(
                CLI_ACTOR,
                f"data.{action}" + ("" if action == "export" or apply else ".dry_run"),
                None,
                {
                    "selector": sel.audit_details(key),
                    "counts": m.counts(),
                    "fields": m.field_counts(),
                    # The path is operator-chosen and often names the subject (``203.0.113.7.jsonl``): only say
                    # whether a file was written.
                    "out": "file" if out else "stdout",
                },
                session=session,
            )
        return result
    finally:
        await dispose_engine()


def _run_or_exit(sel: Selector, *, action: str, apply: bool, out: Path | None) -> dict[str, Any]:
    try:
        return asyncio.run(_run(sel, action=action, apply=apply, out=out))
    except SubjectKeyError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(1) from None


def _counts_line(counts: dict[str, int]) -> str:
    return ", ".join(f"{k}={v}" for k, v in counts.items())


@app.command("purge")
def purge_cmd(
    ip: str | None = typer.Option(None, "--ip", help="Source IP address"),
    cidr: str | None = typer.Option(None, "--cidr", help="Network, e.g. 203.0.113.0/24 (instead of --ip)"),
    session_id: str | None = typer.Option(None, "--session", help="Actor session id"),
    before: str | None = typer.Option(None, "--before", help="Only data older than this (ISO 8601)"),
    yes: bool = typer.Option(False, "--yes", help="Actually delete (default: dry run, counts only)"),
) -> None:
    """Delete / scrub everything stored about a source IP, an actor session or a time range."""
    sel = parse_selector(ip, session_id, before, cidr)
    result = _run_or_exit(sel, action="purge", apply=yes, out=None)
    verb = "purged" if yes else "would purge (dry run; add --yes)"
    typer.echo(f"{verb}: {_counts_line(result['counts'])}")
    if result["fields"]:
        typer.echo(f"fields: {_counts_line(result['fields'])}")


@app.command("export")
def export_cmd(
    ip: str | None = typer.Option(None, "--ip", help="Source IP address"),
    cidr: str | None = typer.Option(None, "--cidr", help="Network, e.g. 203.0.113.0/24 (instead of --ip)"),
    session_id: str | None = typer.Option(None, "--session", help="Actor session id"),
    before: str | None = typer.Option(None, "--before", help="Only data older than this (ISO 8601)"),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Write JSONL here (mode 600) instead of stdout"
    ),
) -> None:
    """Export everything stored about a source IP / session as JSONL ({"table": ..., "row": {...}} per line)."""
    sel = parse_selector(ip, session_id, before, cidr)
    result = _run_or_exit(sel, action="export", apply=False, out=out)
    lines = [json.dumps(r, ensure_ascii=False, default=str) for r in result["records"]]
    if out is None:
        for line in lines:
            typer.echo(line)
        return
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("".join(line + "\n" for line in lines))
    typer.echo(f"exported {len(lines)} records to {out}: {_counts_line(result['counts'])}", err=True)
    if result["fields"]:
        typer.echo(f"fields: {_counts_line(result['fields'])}", err=True)


def _legacy_matches(details: dict[str, Any], kind: str, canonical: str) -> bool:
    """Entries written before #236 hold the subject in plaintext under ``selector.ip`` / ``selector.session``."""
    selector = details.get("selector")
    if not isinstance(selector, dict):
        return False
    stored = selector.get("ip" if kind == "ip" else "session") if kind != "cidr" else None
    if not isinstance(stored, str):
        return False
    try:
        return canonical_subject(kind, stored) == canonical  # type: ignore[arg-type]
    except ValueError:
        return False


async def lookup_audit(kind: SubjectKind, canonical: str, key: bytes | None) -> list[dict[str, Any]]:
    """Audit entries of ``tokiwa data ...`` runs whose selector was this subject (newest last)."""
    from tokiwa.db.models.core import AuditRow
    from tokiwa.db.session import create_all, dispose_engine, init_engine, session_scope

    wanted = subject_hmac(key, kind, canonical) if key is not None else None
    found: list[dict[str, Any]] = []
    init_engine()
    try:
        await create_all()
        async with session_scope() as session:
            # Filtered in Python: JSON querying differs between SQLite and PostgreSQL, and the action prefix keeps the
            # candidate set to the (few) data purge / export runs.
            stmt = select(AuditRow).where(AuditRow.action.like("data.%")).order_by(AuditRow.created_at)
            for row in (await session.execute(stmt)).scalars():
                details = row.details or {}
                selector = details.get("selector") if isinstance(details.get("selector"), dict) else {}
                hashed = wanted is not None and any(
                    isinstance(s, dict) and s.get("kind") == kind and s.get("hmac") == wanted
                    for s in (selector or {}).get("subject", [])
                )
                legacy = _legacy_matches(details, kind, canonical)
                if hashed or legacy:
                    found.append(
                        {
                            "time": ensure_utc(row.created_at).isoformat(),
                            "action": row.action,
                            "counts": details.get("counts", {}),
                            "legacy_plaintext": legacy and not hashed,
                        }
                    )
    finally:
        await dispose_engine()
    return found


@app.command("audit-lookup")
def audit_lookup_cmd(
    ip: str | None = typer.Option(None, "--ip", help="Source IP address"),
    cidr: str | None = typer.Option(
        None, "--cidr", help="Network, exactly as it was given to purge / export"
    ),
    session_id: str | None = typer.Option(None, "--session", help="Actor session id"),
) -> None:
    """Was this subject purged / exported before, and when? (the audit log keeps only keyed hashes, #236)"""
    given = [(k, v) for k, v in (("ip", ip), ("cidr", cidr), ("session", session_id)) if v]
    if len(given) != 1:
        raise typer.BadParameter("give exactly one of --ip, --cidr, --session")
    kind, value = given[0]
    try:
        canonical = canonical_subject(kind, value)  # type: ignore[arg-type]
    except ValueError:
        raise typer.BadParameter(f"--{kind}: not a valid value: {value!r}") from None
    try:
        key = load_key(create=False)
    except SubjectKeyError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(1) from None
    if key is None:
        typer.echo(
            f"note: {KEY_FILE_NAME} does not exist in the data directory, so no hashed audit entry can exist or be "
            "matched here (restore it from a backup if it was lost); entries from before #236 are still checked.",
            err=True,
        )
    entries = asyncio.run(lookup_audit(kind, canonical, key))  # type: ignore[arg-type]
    if not entries:
        typer.echo("no matching data purge / export entry in the audit log")
        return
    for e in entries:
        note = "  (plaintext entry from before #236)" if e["legacy_plaintext"] else ""
        typer.echo(f"{e['time']}  {e['action']}  {_counts_line(e['counts'])}{note}")
