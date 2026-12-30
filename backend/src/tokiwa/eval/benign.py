"""Benign regression set: replay non-malicious traffic and require that no block is proposed (ADR-0012 S1, #210 (1)).

Why: false positives were only ever found by audits (#153 #154 #90). This puts a small benign corpus
(:mod:`tokiwa.eval.benign_corpus`, from audit L16 pass 2) through the real pipeline (detectors, correlation, triage with
the mock LLM, response proposals) in an isolated database, like ``tokiwa eval run`` does, and checks:

1. **zero ``block_ip`` proposals** - a benign visitor must never be offered to the approver for blocking. The one
   documented exception is :data:`KNOWN_BLOCK_GAPS` (a scenario for which S2 cannot yet help, with the reason);
   ``--strict`` ignores it and demands zero;
2. the **total number of proposals does not exceed the recorded baseline** (:data:`BASELINE_MAX_PROPOSALS`, measured
   below). A new detector or a looser threshold that makes ordinary traffic raise proposals fails here;
3. **no incident is attributed to an AI agent** (#203): a person who posts technical text must not be taken for one;
4. the allowlist the operator declares for the authorised vulnerability scan took effect (otherwise the check would
   be measuring an undeclared scan, not an operator who did their part).

What it does **not** prove: the corpus is small and was collected by an audit. It is a guard against regressions on
*these* scenarios, not an estimate of the false-positive rate of a real site. Mock LLM: triage is the rule fallback
(``triage.fallback``), so this checks the rules path and the proposal conditions, not what a real model recommends.

The scan scenario's allowlist is declared the way an operator does it - ``POST /alert-suppressions`` with a source
CIDR (/32 of the scanner), ``hours`` and a reason - through the same function the route calls
(:func:`tokiwa.detect.suppress.create_suppression`), before the first event is replayed.
"""

from __future__ import annotations

import logging
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tokiwa.config import get_settings
from tokiwa.db.session import session_scope
from tokiwa.detect import suppress
from tokiwa.eval import benign_corpus
from tokiwa.eval.harness import ReplayOptions, RunResults, replay
from tokiwa.schemas.alert_suppressions import AlertSuppressionIn, AlertSuppressionKind, AlertSuppressionMode
from tokiwa.schemas.common import ActorType

log = logging.getLogger(__name__)

SCAN_SCENARIO = "internal_authorised_scan"
CORPUS_SEED = 1
ALLOWLIST_HOURS = 24.0
BLOCK_ACTIONS = frozenset({"block_ip"})

# Scenarios whose block_ip proposal is known and tolerated, with why. A block_ip anywhere else fails the check; so does
# a known scenario that gets *more* block proposals than listed. ``--strict`` ignores this table. Measured 2026-12-12 and,
# after #203, 2026-12-23: the ADR-0012 S2 hypothesis does not hold for this scenario - the one IP posts technical text to
# 11 routes that carry alerts of other rules (web.path_traversal, web.ssrf, web.xss, sigma, ...), so "attack alerts on two
# routes" is true and does not separate this visitor from an attacker. #203 only took away the second reason (the incident
# is no longer attributed to an AI agent). Remove the entry when the criterion is revisited (HANDOFF 要判断); do not add
# entries to make a run pass.
KNOWN_BLOCK_GAPS: dict[str, tuple[int, str]] = {
    "text_user": (1, "27 technical texts on 11 routes: the route criterion does not separate this visitor"),
}

# Total proposals (all types) the corpus may raise. Measured 2026-12-12 with the allowlist declared and S2
# (block_ip needs corroboration) in force: see docs/handoff/2026-12-12-p12-lane.md. Raise it only on purpose, with the
# reason in the commit message; lowering it is always fine.
BASELINE_MAX_PROPOSALS = 2


@dataclass
class Proposal:
    action_type: str
    target: str
    status: str
    proposed_by: str
    scenario: str


@dataclass
class BenignRun:
    events: int = 0
    alerts: list[dict[str, Any]] = field(default_factory=list)
    incidents: int = 0
    proposals: list[Proposal] = field(default_factory=list)
    scenarios: dict[str, str] = field(default_factory=dict)  # source ip -> scenario
    scan_ip: str = ""
    allowlist_hits: int = 0
    # scenarios with an incident attributed to an AI agent
    ai_incidents: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _scenario(scenarios: dict[str, str], target: str) -> str:
    """Scenario of a proposal target (an address, or a prefix when triage proposed one for a whole range)."""
    return scenarios.get(target.split("/")[0], "?")


async def declare_scan_allowlist(scan_ip: str) -> None:
    """What an operator does before an authorised scan: an allowlist for the scanner, with a duration and a reason."""
    body = AlertSuppressionIn(
        kind=AlertSuppressionKind.ALLOWLIST,
        mode=AlertSuppressionMode.DOWNGRADE,
        source_cidr=f"{scan_ip}/32",
        hours=ALLOWLIST_HOURS,
        reason="benign-check: authorised internal vulnerability scan (declared before the scan, as an operator does)",
    )
    async with session_scope() as session:
        await suppress.create_suppression(session, body, actor="benign-check", settings=get_settings())


def _proposals(db_path: Path, scenarios: dict[str, str]) -> list[Proposal]:
    con = sqlite3.connect(db_path)
    try:
        rows = con.execute(
            "select action_type, target, status, proposed_by from response_actions order by created_at"
        ).fetchall()
    finally:
        con.close()
    return [Proposal(r[0], r[1], r[2], r[3], _scenario(scenarios, r[1])) for r in rows]


def _allowlist_hits(db_path: Path) -> int:
    con = sqlite3.connect(db_path)
    try:
        row = con.execute(
            "select coalesce(sum(hits), 0) from alert_suppressions where kind = 'allowlist'"
        ).fetchone()
    finally:
        con.close()
    return int(row[0]) if row else 0


async def run_benign(work_dir: Path) -> BenignRun:
    """Replay the corpus (mock LLM) into ``work_dir`` and collect what was raised."""
    events = benign_corpus.build(CORPUS_SEED)
    scenarios = dict(benign_corpus.SCEN)
    scan_ips = [ip for ip, name in scenarios.items() if name == SCAN_SCENARIO]
    if len(scan_ips) != 1:
        raise RuntimeError(f"the corpus must have exactly one {SCAN_SCENARIO} source, found {len(scan_ips)}")
    scan_ip = scan_ips[0]

    async def setup() -> None:
        await declare_scan_allowlist(scan_ip)

    # The alert_suppressions table lives in the isolated eval database; the hook runs after it is created.
    res: RunResults = await replay(events, work_dir, ReplayOptions(llm="mock", setup=setup))
    db_path = work_dir / "eval.db"
    return BenignRun(
        events=len(events),
        alerts=res.alerts,
        incidents=len(res.incidents),
        proposals=_proposals(db_path, scenarios),
        scenarios=scenarios,
        scan_ip=scan_ip,
        allowlist_hits=_allowlist_hits(db_path),
        ai_incidents=[
            _scenario(scenarios, ip)
            for inc in res.incidents
            if str(inc.get("actor_type")) == ActorType.AI_AGENT.value
            for ip in inc.get("source_ips") or ["?"]
        ],
        notes=list(res.notes),
    )


def known_gaps(run: BenignRun) -> list[str]:
    """Tolerated block proposals (see :data:`KNOWN_BLOCK_GAPS`), for the report."""
    return [
        f"known gap: {p.action_type} {p.target} [{p.scenario}]: {KNOWN_BLOCK_GAPS[p.scenario][1]}"
        for p in run.proposals
        if p.action_type in BLOCK_ACTIONS and p.scenario in KNOWN_BLOCK_GAPS
    ]


def check(run: BenignRun, *, max_proposals: int = BASELINE_MAX_PROPOSALS, strict: bool = False) -> list[str]:
    """Problems found (empty = the benign regression set passes)."""
    problems: list[str] = []
    allowed = {} if strict else {k: v[0] for k, v in KNOWN_BLOCK_GAPS.items()}
    seen: Counter[str] = Counter()
    for p in (p for p in run.proposals if p.action_type in BLOCK_ACTIONS):
        seen[p.scenario] += 1
        if seen[p.scenario] > allowed.get(p.scenario, 0):
            problems.append(
                f"block proposal for benign traffic: {p.action_type} {p.target} ({p.scenario}, {p.proposed_by})"
            )
    if len(run.proposals) > max_proposals:
        listing = ", ".join(f"{p.action_type}:{p.scenario}" for p in run.proposals)
        problems.append(f"{len(run.proposals)} proposals exceed the baseline of {max_proposals} ({listing})")
    if run.ai_incidents:
        problems.append(
            f"incident(s) of benign traffic attributed to an AI agent: {', '.join(run.ai_incidents)}"
        )
    loud = [a for a in run.alerts if a.get("source_ip") == run.scan_ip and str(a.get("severity")) != "info"]
    if loud:
        problems.append(
            f"the declared allowlist did not cover the authorised scan: {len(loud)} alert(s) above info severity"
        )
    if run.allowlist_hits <= 0:
        problems.append("the declared allowlist was never hit (the authorised scan raised nothing to allow)")
    return problems


def summary(run: BenignRun) -> str:
    sev = Counter(str(a.get("severity")) for a in run.alerts)
    kinds = Counter(p.action_type for p in run.proposals)
    lines = [
        f"events {run.events}, alerts {len(run.alerts)} {dict(sev)}, incidents {run.incidents}, "
        f"proposals {len(run.proposals)} {dict(kinds)}, allowlist hits {run.allowlist_hits}",
    ]
    lines += known_gaps(run)
    lines += [
        f"  proposal {p.action_type} {p.target} [{p.scenario}] ({p.proposed_by}, {p.status})"
        for p in run.proposals
    ]
    return "\n".join(lines)
