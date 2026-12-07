"""What an approver should know about a proposal's target, collected when the proposal is made.

Everything here is *read-only* and informational, except where :mod:`tokiwa.respond.service` uses it to withhold
auto-approval (``high_impact``) or to choose the TTL (:func:`escalated_ttl`). Nothing here executes anything.

- #129 (b): TTL escalation for an address that comes back after an earlier block expired (:func:`count_prior_blocks`,
  :func:`escalated_ttl`).
- #187 (B): impact estimate for the address (:func:`impact_estimate`): other actor sessions, user agents and users who
  logged in successfully from it in the last ``response.impact_window_hours``. A shared address that is not in
  ``shared_cidrs`` (public VPN, Tor exit, cloud NAT) shows up as many sessions / agents / users.
- #186 (B): evidence whose source address was taken from X-Forwarded-For (:func:`xff_summary`).
- #202: datasets the address was also seen on that do not pass through the Gate (:func:`gate_coverage`).

Where to adjust: ``response.ttl_escalation_*``, ``response.impact_*``, ``response.gate_coverage_window_hours``.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from tokiwa.config import ResponseSettings
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.models.telemetry import ActorSessionRow, EventRow
from tokiwa.db.session import session_scope
from tokiwa.respond.validate import Network, parse_network
from tokiwa.schemas.events import EventKind
from tokiwa.schemas.response import ActionStatus

log = logging.getLogger(__name__)

# Upper bound of rows scanned in Python when the target is a range (SQL cannot match a CIDR against a string column).
SCAN_LIMIT = 5000
GATE_DATASET_PREFIX = "gate."
# Server-derived datasets (a trip record built from a stored event): not an access path of their own.
DERIVED_DATASET_PREFIXES = ("deception.",)
PEER_LABEL = "gate.peer_ip"
# TODO(verify): there is no common schema for authentication events yet (EventKind.AUTH has no user / outcome
# field and no bundled sensor emits one). This is the label convention the estimate understands; a sensor that
# sets other names is simply not counted (login_users stays null when no event carries them).
AUTH_OUTCOME_LABEL = "auth.outcome"
AUTH_USER_LABEL = "auth.user"
AUTH_SUCCESS_VALUES = frozenset({"success", "succeeded", "ok"})


def _network(target: str) -> Network | None:
    try:
        return parse_network(target)
    except Exception:
        return None


def _in(net: Network, ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.version == net.version and addr in net


def _is_single(net: Network) -> bool:
    return net.num_addresses == 1


# ---------------------------------------------------------------- #129 (b) TTL escalation


async def count_prior_blocks(action_type: str, target: str, now: datetime, lookback_days: int) -> int:
    """How many earlier actions of the same type and exactly the same target ran and expired in the look-back.

    Rejected / failed / reverted rows are not counted: a person (or a settings change) said they were wrong.
    Overlapping prefixes are deliberately *not* matched: a /24 that expired says nothing about one address in it,
    and a single address that expired says nothing about the /24 around it (see docs/handoff/2026-12-07-respond.md).
    """
    since = now - timedelta(days=lookback_days)
    async with session_scope() as session:
        return int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(ResponseActionRow)
                    .where(
                        ResponseActionRow.action_type == action_type,
                        ResponseActionRow.target == target,
                        ResponseActionRow.status == ActionStatus.EXPIRED.value,
                        ResponseActionRow.executed_at.is_not(None),
                        ResponseActionRow.executed_at >= since,
                    )
                )
            ).scalar_one()
        )


def escalated_ttl(prior_blocks: int, requested: int, settings: ResponseSettings) -> tuple[int, int | None]:
    """``(ttl, step)`` for the ``prior_blocks + 1``-th block. ``step`` is the ladder value used (None: not escalated).

    The first block keeps ``requested``. Later blocks get ``max(requested, steps[min(n - 1, last)])``, capped at
    ``max_ttl_minutes``.
    """
    if prior_blocks < 1 or not settings.ttl_escalation_steps_minutes:
        return requested, None
    steps = settings.ttl_escalation_steps_minutes
    step = steps[min(prior_blocks, len(steps) - 1)]
    return min(max(requested, step), settings.max_ttl_minutes), step


# ---------------------------------------------------------------- #187 impact estimate


async def impact_estimate(
    target: str,
    settings: ResponseSettings,
    now: datetime,
    *,
    evidence_session_ids: Iterable[str] = (),
    evidence_user_agents: Iterable[str] = (),
) -> dict[str, Any] | None:
    """Counts for the address in the window, or None when the estimate is off (``impact_window_hours = 0``).

    ``other_*`` leave out what the proposal's own evidence shows (its sessions and their user agents): an attacker
    that rotates user agents must not trip the limit by itself. ``exceeded`` lists the limits that are exceeded.
    """
    if settings.impact_window_hours <= 0:
        return None
    net = _network(target)
    if net is None:
        return None
    since = now - timedelta(hours=settings.impact_window_hours)
    ev_sessions = set(evidence_session_ids)
    ev_uas = {u for u in evidence_user_agents if u}
    single = _is_single(net)
    truncated = False

    async with session_scope() as session:
        stmt = select(ActorSessionRow.id, ActorSessionRow.source_ip, ActorSessionRow.user_agent).where(
            ActorSessionRow.last_seen >= since
        )
        if single:
            stmt = stmt.where(ActorSessionRow.source_ip == str(net.network_address))
        else:
            stmt = stmt.limit(SCAN_LIMIT)
        sess_rows = [
            (i, ip, ua) for i, ip, ua in (await session.execute(stmt)).all() if single or _in(net, ip)
        ]
        if not single and len(sess_rows) >= SCAN_LIMIT:
            truncated = True

        astmt = select(EventRow.data).where(
            EventRow.kind == EventKind.AUTH.value, EventRow.timestamp >= since
        )
        if single:
            astmt = astmt.where(EventRow.source_ip == str(net.network_address)).limit(SCAN_LIMIT)
        else:
            astmt = astmt.limit(SCAN_LIMIT)
        auth_data = [d for (d,) in (await session.execute(astmt)).all() if isinstance(d, dict)]
        if len(auth_data) >= SCAN_LIMIT:
            truncated = True

    other = [(i, ua) for i, _ip, ua in sess_rows if i not in ev_sessions]
    uas_all = {ua for _i, _ip, ua in sess_rows if ua}
    uas_other = {ua for _i, ua in other if ua} - ev_uas

    auth_events = 0
    users: set[str] = set()
    recognised = False
    for data in auth_data:
        if not single:
            src_obj = data.get("source")
            if not _in(net, src_obj.get("ip") if isinstance(src_obj, dict) else None):
                continue
        auth_events += 1
        raw_labels = data.get("labels")
        labels: dict[str, Any] = raw_labels if isinstance(raw_labels, dict) else {}
        outcome = str(labels.get(AUTH_OUTCOME_LABEL, "")).lower()
        user = labels.get(AUTH_USER_LABEL)
        if outcome and user:
            recognised = True
            if outcome in AUTH_SUCCESS_VALUES:
                users.add(str(user)[:128])
    login_users: int | None = len(users) if recognised else None

    exceeded: list[str] = []
    if len(other) > settings.impact_max_sessions:
        exceeded.append("sessions")
    if len(uas_other) > settings.impact_max_user_agents:
        exceeded.append("user_agents")
    if login_users is not None and login_users > settings.impact_max_login_users:
        exceeded.append("login_users")
    return {
        "window_hours": settings.impact_window_hours,
        "sessions": len(sess_rows),
        "other_sessions": len(other),
        "user_agents": len(uas_all),
        "other_user_agents": len(uas_other),
        "login_users": login_users,
        "auth_events": auth_events,
        "limits": {
            "sessions": settings.impact_max_sessions,
            "user_agents": settings.impact_max_user_agents,
            "login_users": settings.impact_max_login_users,
        },
        "exceeded": exceeded,
        "truncated": truncated,
    }


def evidence_session_ids_and_uas(
    events: Mapping[str, Mapping[str, Any]], target: str
) -> tuple[set[str], set[str]]:
    """Session ids and user agents of the evidence events whose source lies in ``target``."""
    net = _network(target)
    sessions: set[str] = set()
    uas: set[str] = set()
    if net is None:
        return sessions, uas
    for data in events.values():
        src = data.get("source")
        if not (isinstance(src, dict) and _in(net, src.get("ip"))):
            continue
        if isinstance(data.get("session_id"), str):
            sessions.add(data["session_id"])
        http = data.get("http")
        if isinstance(http, dict) and isinstance(http.get("user_agent"), str):
            uas.add(http["user_agent"])
    return sessions, uas


# ---------------------------------------------------------------- #186 X-Forwarded-For


def xff_summary(events: Mapping[str, Mapping[str, Any]], target: str) -> dict[str, Any] | None:
    """Evidence events for ``target`` whose address came from X-Forwarded-For, or None when there are none.

    The Gate sets the label ``gate.peer_ip`` (the TCP peer) only when it replaced the source address with the one
    from X-Forwarded-For. The label is sender-controlled for events from ingest tokens without the gate scope, so
    this is a warning for the approver, not a trust decision.
    """
    net = _network(target)
    if net is None:
        return None
    total = 0
    derived = 0
    peers: list[str] = []
    for data in events.values():
        src = data.get("source")
        ip = src.get("ip") if isinstance(src, dict) else None
        if not _in(net, ip):
            continue
        total += 1
        labels = data.get("labels")
        peer = labels.get(PEER_LABEL) if isinstance(labels, dict) else None
        if isinstance(peer, str) and peer and peer != ip:
            derived += 1
            if peer not in peers and len(peers) < 5:
                peers.append(peer)
    if derived == 0:
        return None
    return {"events": derived, "of_events": total, "peer_ips": peers}


# ---------------------------------------------------------------- #202 Gate coverage


def is_gate_dataset(dataset: str) -> bool:
    return dataset.startswith(GATE_DATASET_PREFIX)


async def gate_coverage(target: str, settings: ResponseSettings, now: datetime) -> dict[str, Any] | None:
    """Datasets of events from ``target`` in the window, and which of them bypass the Gate (None when off / none seen).

    A Gate action (block_ip / rate_limit / tarpit / deceive) acts only on requests that pass through the Gate; the
    same address reaching the site on another path (nginx.access, a direct upstream, a network sensor) is not
    affected. This is a snapshot taken when the proposal is made.
    """
    if settings.gate_coverage_window_hours <= 0:
        return None
    net = _network(target)
    if net is None:
        return None
    since = now - timedelta(hours=settings.gate_coverage_window_hours)
    counts: dict[str, int] = {}
    async with session_scope() as session:
        if _is_single(net):
            rows = (
                await session.execute(
                    select(EventRow.dataset, func.count())
                    .where(EventRow.source_ip == str(net.network_address), EventRow.timestamp >= since)
                    .group_by(EventRow.dataset)
                )
            ).all()
            counts = {str(d): int(c) for d, c in rows}
        else:
            rows2 = (
                await session.execute(
                    select(EventRow.source_ip, EventRow.dataset, func.count())
                    .where(EventRow.source_ip.is_not(None), EventRow.timestamp >= since)
                    .group_by(EventRow.source_ip, EventRow.dataset)
                    .limit(SCAN_LIMIT)
                )
            ).all()
            for ip, d, c in rows2:
                if _in(net, ip):
                    counts[str(d)] = counts.get(str(d), 0) + int(c)
    if not counts:
        return None
    non_gate = sorted(
        d for d in counts if not is_gate_dataset(d) and not d.startswith(DERIVED_DATASET_PREFIXES)
    )
    return {
        "window_hours": settings.gate_coverage_window_hours,
        "datasets": dict(sorted(counts.items())),
        "non_gate_datasets": non_gate,
        "covered_by_gate": not non_gate,
    }


def lang_of(settings_lang: str | None) -> str:
    return "en" if settings_lang == "en" else "ja"


def describe(
    kind: str, lang: str, **v: Any
) -> str:  # human sentences for reason / validation_notes (one place, ja + en)
    ja = lang == "ja"
    if kind == "ttl":
        n, ttl, step = v["n"], v["ttl"], v["step"]
        return (
            f"{n} 回目の遮断 → TTL {ttl} 分（過去 {v['days']} 日に同じ対象への遮断が {n - 1} 回。段階 {step} 分）"
            if ja
            else f"Block #{n} of this target -> TTL {ttl} min ({n - 1} earlier block(s) in {v['days']} days; step {step} min)"
        )
    if kind == "ttl_auto":
        n = v["n"]
        return (
            f"{n} 回目の遮断だが自動承認のため段階延長は適用しない（基本 TTL {v['ttl']} 分）"
            if ja
            else f"Block #{n}, but auto-approved proposals keep the base TTL ({v['ttl']} min)"
        )
    if kind == "impact":
        e = v["estimate"]
        logins = "-" if e["login_users"] is None else str(e["login_users"])
        names = ", ".join(e["exceeded"])
        return (
            f"影響見積もり（直近 {e['window_hours']} 時間）: 他セッション {e['other_sessions']}、他 UA {e['other_user_agents']}、"
            f"ログイン成功ユーザー {logins}。しきい値超過（{names}）: 共有 IP の可能性があるため自動承認しない"
            if ja
            else f"Impact estimate (last {e['window_hours']} h): {e['other_sessions']} other sessions, "
            f"{e['other_user_agents']} other user agents, {logins} users logged in. Over the limit ({names}): the address may be "
            "shared; never auto-approved"
        )
    if kind == "xff":
        return (
            f"X-Forwarded-For 由来: 証拠 {v['x']['events']} 件の送信元は XFF から決まったもの（TCP 接続元 {', '.join(v['x']['peer_ips'])}）。"
            "ヘッダは詐称され得る"
            if ja
            else f"Derived from X-Forwarded-For: {v['x']['events']} evidence event(s) took their source from the header "
            f"(TCP peer {', '.join(v['x']['peer_ips'])}); the header can be forged"
        )
    if kind == "non_gate":
        ds = ", ".join(v["datasets"])
        return (
            f"この経路は Gate を通らないので遮断されません（Gate 以外の dataset: {ds}）"
            if ja
            else f"These paths do not go through the Gate, so this action will not affect them (non-Gate datasets: {ds})"
        )
    raise ValueError(kind)


__all__: Sequence[str] = [
    "count_prior_blocks",
    "describe",
    "escalated_ttl",
    "evidence_session_ids_and_uas",
    "gate_coverage",
    "impact_estimate",
    "xff_summary",
]
