"""The decisions behind the internal alerts: LLM budget thresholds, triage backlog, silent sensors, audit-row health,
an unusable deception key.

Everything that decides *whether* to raise is a plain function over numbers (testable without a database); the
job in :mod:`tokiwa.selfmon.jobs` reads the state, calls these, and writes the alert through :mod:`~tokiwa.selfmon.claims`.

All findings are ``system.*`` alerts with **no source IP, no IP in any entity and no evidence events**. That is on
purpose and the reason they cannot be turned into a response proposal or reach the LLM:

* triage proposes an action only for an address that appears in the alert's evidence events (none here), and
  ``_verdict`` answers with the rule-based verdict (no LLM call) when there is no evidence to cite;
* what ends up in the text is server-side state (counts, USD, token *names* chosen by an admin). The one value that
  comes from outside a trusted source is the token name, which only an admin can set; a sensor's own claims (a
  heartbeat body, its sensor id) are never read.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select

from tokiwa.config import DeceptionSettings, SelfMonitorSettings
from tokiwa.db.models.detection import AlertRow
from tokiwa.db.session import session_scope
from tokiwa.deception.gate_derive import GateDeriveError, load_gate_keys
from tokiwa.llm.audit_ledger import BudgetStatus
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.selfmon import claims
from tokiwa.selfmon.silence import SensorToken
from tokiwa.util import short_hash

RULE_SILENT = "system.sensor_silent"
RULE_BUDGET = "system.llm_budget"
RULE_BACKLOG = "system.triage_backlog"
RULE_AUDIT_GAP = "system.llm_audit_gap"
RULE_DECEPTION_CONFIG = "system.deception_config"
SYSTEM_TAGS = ["system", "self-monitoring"]


# ------------------------------------------------------------------------------------------------ silent sensors
def silent_claim_key(token: SensorToken) -> str:
    """One silence = one (token, last_used): a sensor that came back and fell silent again has a new last_used."""
    return claims.key("silent", short_hash(f"{token.id}|{token.last_used.isoformat()}", 40))


def silent_draft(token: SensorToken, now: datetime, cfg: SelfMonitorSettings) -> AlertDraft:
    minutes = int((now - token.last_used).total_seconds() // 60)
    kind = "Gate" if "gate" in token.scopes else "Sensor"
    return AlertDraft(
        rule_id=RULE_SILENT,
        title=f"{kind} token '{token.name[:128]}' has not been heard from for {minutes} min",
        description=(
            f"The API token '{token.name[:128]}' (scopes: {', '.join(token.scopes)}) was used before and has not "
            f"authenticated for {minutes} minutes (limit: selfmon.silence_minutes={cfg.silence_minutes:g}). The "
            "agent or Gate holding it may have stopped, lost its route to this server, or been given another token; "
            "until it is back, its host or application is not monitored. Agents send a small heartbeat when they have "
            "nothing else to send, so a quiet log alone does not cause this. Limits: one token shared by several "
            "sensors cannot be told apart, and a request answered with 503 is not counted. To stop reporting a "
            "sensor that is switched off on purpose, revoke its token or add it to selfmon.silence_exclude."
        ),
        severity=Severity.MEDIUM,
        confidence=0.7,
        category=AlertCategory.ANOMALY,
        entities={"token": token.name[:128], "token_id": token.id[:64]},
        tags=[*SYSTEM_TAGS, "sensor", "silence"],
        fingerprint=f"{RULE_SILENT}|{token.id}|{token.last_used.isoformat()}",
        details={
            "last_used": token.last_used.isoformat(),
            "last_used_ip": token.last_used_ip,
            "silent_minutes": minutes,
            "scopes": list(token.scopes),
        },
    )


# ------------------------------------------------------------------------------------------------ LLM budget
def budget_claim_key(threshold: float) -> str:
    return claims.key("budget", f"{threshold:.4f}")


def budget_severity(threshold: float) -> Severity:
    if threshold >= 1.0:
        return Severity.HIGH
    if threshold >= 0.8:
        return Severity.MEDIUM
    return Severity.INFO


def plan_budget(
    ratio: float, thresholds: list[float], armed_off: set[float], margin: float
) -> tuple[list[float], list[float]]:
    """(thresholds crossed upward and not yet reported, thresholds to re-arm).

    ``armed_off`` = thresholds already reported (their claim exists). A reported threshold is re-armed only below
    ``threshold - margin``: the figure is a moving 24 h sum, and without the margin a spend hovering at 80 % would
    report it every time it flickers across.
    """
    listed = set(thresholds)
    rearm = sorted(t for t in armed_off if t not in listed or ratio < t - margin)
    fire = sorted(t for t in thresholds if t not in armed_off and ratio >= t)
    return fire, rearm


def budget_draft(threshold: float, status: BudgetStatus) -> AlertDraft:
    ratio = status.ratio or 0.0
    pct = round(threshold * 100)
    over = status.exceeded
    return AlertDraft(
        rule_id=RULE_BUDGET,
        title=(
            f"LLM budget exhausted: ${status.spent_usd:.2f} of ${status.budget_usd:.2f} spent in the last 24 h"
            if over and threshold >= 1.0
            else f"LLM budget at {round(ratio * 100)} % ({pct} % threshold reached)"
        ),
        description=(
            f"The last 24 hours of LLM calls cost ${status.spent_usd:.2f}; llm.daily_budget_usd is "
            f"${status.budget_usd:.2f} (ratio {ratio:.2f}, threshold {threshold:.2f}). "
            + (
                "New LLM calls are refused until the 24 h window frees budget: triage falls back to the rule-based "
                "verdict (detection is not affected) and copilot / intel advice stop. "
                if over
                else "At 100 % new LLM calls are refused and triage falls back to the rule-based verdict. "
            )
            + "The figure is a moving 24 h sum, so it also falls on its own. Check what is spending (the LLM page, "
            "triage.min_severity_for_llm, a flood of alerts) before raising llm.daily_budget_usd."
        ),
        severity=budget_severity(threshold),
        confidence=0.95,
        category=AlertCategory.ANOMALY,
        entities={"component": "llm", "threshold": f"{threshold:.2f}"},
        tags=[*SYSTEM_TAGS, "llm", "budget"],
        fingerprint=f"{RULE_BUDGET}|{threshold:.4f}",
        details={
            "threshold": threshold,
            "ratio": ratio,
            "spent_usd": status.spent_usd,
            "budget_usd": status.budget_usd,
            "db_ok": status.db_ok,
        },
    )


@dataclass
class AuditSeen:
    """What this *process* already told the operator about its audit-row problems (the ledger is per process)."""

    dropped: int = 0
    db_ok: bool = True

    def reset(self) -> None:
        self.dropped, self.db_ok = 0, True


audit_seen = AuditSeen()


def audit_gap_draft(status: BudgetStatus, *, reasons: list[str]) -> AlertDraft:
    return AlertDraft(
        rule_id=RULE_AUDIT_GAP,
        title="LLM call audit rows could not be written: the budget figure may be too low",
        description=(
            "The LLM budget is computed from the audit rows of llm_calls. "
            + "; ".join(reasons)
            + f". Rows waiting to be retried: {status.pending_audit_rows}; given up on since this process started: "
            f"{status.dropped_audit_rows} (${status.dropped_cost_usd:.2f}, still counted against the budget for 24 h). "
            "Usually the database is full, locked or unreachable (see /api/v1/health/ready). The counters are per "
            "worker process."
        ),
        severity=Severity.MEDIUM,
        confidence=0.9,
        category=AlertCategory.ANOMALY,
        entities={"component": "llm"},
        tags=[*SYSTEM_TAGS, "llm", "audit"],
        fingerprint=RULE_AUDIT_GAP,
        details={
            "pending_audit_rows": status.pending_audit_rows,
            "dropped_audit_rows": status.dropped_audit_rows,
            "dropped_cost_usd": status.dropped_cost_usd,
            "db_ok": status.db_ok,
        },
    )


def audit_gap_reasons(status: BudgetStatus, seen: AuditSeen) -> list[str]:
    """New audit-row trouble since this process last reported (edge-triggered, so a lasting problem is one alert)."""
    reasons: list[str] = []
    if not status.db_ok and seen.db_ok:
        reasons.append(
            "the database could not be read for the spend figure (only this process's own spending counts)"
        )
    if status.dropped_audit_rows > seen.dropped:
        reasons.append(f"{status.dropped_audit_rows - seen.dropped} audit row(s) were given up on")
    seen.db_ok = status.db_ok
    seen.dropped = max(seen.dropped, status.dropped_audit_rows)
    return reasons


# ------------------------------------------------------------------------------------------------ triage backlog
@dataclass(frozen=True)
class Backlog:
    count: int
    oldest_age_seconds: float | None


# Same horizon as the triage sweep (triage.service._SWEEP_MAX_AGE): older leftovers are never handled by it, so
# counting them would make "oldest waits N minutes" permanently true on an installation with days-old alerts.
BACKLOG_MAX_AGE = timedelta(hours=24)


async def triage_backlog_status(now: datetime) -> Backlog:
    """Alerts the automatic triage still owes a verdict (last 24 h), and how long the oldest has waited."""
    from tokiwa.triage.service import _TRIAGE_OWNED

    async with session_scope() as session:
        count, oldest = (
            await session.execute(
                select(func.count(), func.min(AlertRow.created_at)).where(
                    AlertRow.triage.is_(None),
                    AlertRow.status.in_([s.value for s in _TRIAGE_OWNED]),
                    AlertRow.created_at >= now - BACKLOG_MAX_AGE,
                )
            )
        ).one()
    age = None
    if oldest is not None:
        from tokiwa.util import ensure_utc

        age = max(0.0, (now - ensure_utc(oldest)).total_seconds())
    return Backlog(count=int(count or 0), oldest_age_seconds=age)


def backlog_exceeded(b: Backlog, cfg: SelfMonitorSettings) -> bool:
    if cfg.backlog_alert_count > 0 and b.count >= cfg.backlog_alert_count:
        return True
    return (
        cfg.backlog_alert_age_minutes > 0
        and b.oldest_age_seconds is not None
        and b.oldest_age_seconds >= cfg.backlog_alert_age_minutes * 60
    )


def backlog_cleared(b: Backlog, cfg: SelfMonitorSettings) -> bool:
    """Below ``backlog_rearm_ratio`` of every enabled threshold: only then may the next episode be reported."""
    r = cfg.backlog_rearm_ratio
    if cfg.backlog_alert_count > 0 and b.count > cfg.backlog_alert_count * r:
        return False
    return not (
        cfg.backlog_alert_age_minutes > 0
        and b.oldest_age_seconds is not None
        and b.oldest_age_seconds > cfg.backlog_alert_age_minutes * 60 * r
    )


def backlog_draft(b: Backlog, cfg: SelfMonitorSettings) -> AlertDraft:
    minutes = None if b.oldest_age_seconds is None else int(b.oldest_age_seconds // 60)
    return AlertDraft(
        rule_id=RULE_BACKLOG,
        title=f"Triage backlog: {b.count} alert(s) waiting for a verdict"
        + (f", the oldest for {minutes} min" if minutes is not None else ""),
        description=(
            f"{b.count} alert(s) of the last 24 hours have no triage verdict"
            + (f"; the oldest was created {minutes} minutes ago" if minutes is not None else "")
            + f" (thresholds: selfmon.backlog_alert_count={cfg.backlog_alert_count}, "
            f"selfmon.backlog_alert_age_minutes={cfg.backlog_alert_age_minutes:g}). The sweep triages at most "
            "triage.sweep_max_per_run alerts per triage.sweep_interval_seconds, most severe first. Causes: an alert "
            "flood, a slow or failing LLM (check the LLM page), triage.max_concurrent too low. Until they are "
            "handled the alerts show only their detector's own severity."
        ),
        severity=Severity.MEDIUM,
        confidence=0.9,
        category=AlertCategory.ANOMALY,
        entities={"component": "triage"},
        tags=[*SYSTEM_TAGS, "triage", "backlog"],
        fingerprint=RULE_BACKLOG,
        details={"count": b.count, "oldest_age_seconds": b.oldest_age_seconds},
    )


# ------------------------------------------------------------------------------------------------ deception key
def deception_key_error(cfg: DeceptionSettings) -> str | None:
    """Why ``deception.gate_derive_key`` / ``gate_derive_old_keys`` cannot be used, or None (fine, unset, or off).

    Settings only (no I/O). The message names the setting, never the value (:class:`GateDeriveError`).
    """
    if not cfg.enabled:
        return None
    try:
        load_gate_keys(cfg)
    except GateDeriveError as exc:
        return str(exc)
    return None


def deception_config_draft(error: str) -> AlertDraft:
    """The key was set on purpose (opt-in, audit #233) and does not work: the deception layer is off until it is fixed.

    Without this the only signs were one ERROR line at startup and ``deception_policy: degraded`` in
    ``/api/v1/health``; the Gate sees a policy without decoys and has nothing to report.
    """
    return AlertDraft(
        rule_id=RULE_DECEPTION_CONFIG,
        title="Deception is off: the Gate derivation key is set but cannot be used",
        description=(
            f"{error}. While it stays like this the Gate policy carries no decoys and no AI canary (the values are "
            "never put back into the policy in their place), so no decoy can be tripped. Fix the key on the server "
            "(a hex string of at least 16 bytes; `tokiwa gate derive-key` makes one, and the same key goes to every "
            "Gate) or unset it to go back to values in the policy. TOKIWA_STRICT_CONFIG=1 refuses to start in this "
            "state. See docs/deception.md section 6."
        ),
        severity=Severity.MEDIUM,
        confidence=0.95,
        category=AlertCategory.ANOMALY,
        entities={"component": "deception"},
        tags=[*SYSTEM_TAGS, "deception", "config"],
        fingerprint=RULE_DECEPTION_CONFIG,
        details={"setting": "deception.gate_derive_key", "error": error[:300]},
    )
