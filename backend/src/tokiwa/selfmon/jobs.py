"""The self-monitoring job (``selfmon.check``): reads the state, raises ``system.*`` alerts once per episode.

**Several workers.** ``runtime.start`` gives *every* process that runs jobs its own copy of every ``@periodic`` job
(there is no leader election; ``tokiwa serve`` is one uvicorn process, but a second replica or ``--workers`` would
be another). Nothing here is kept in memory except the audit-row edge trigger, which is about that process's own
ledger: the "already reported" state is in the database (:mod:`tokiwa.selfmon.claims`), so two copies racing for the
same episode produce one alert, and a restart does not report it again. A replica started with ``--no-jobs`` runs
none of this.

The first run waits 3 minutes after the process started: a server that was down for a while would otherwise find
every sensor "silent" before their shippers (backoff up to 2 min) have reconnected.
"""

from __future__ import annotations

import logging
from datetime import datetime

from tokiwa.config import get_settings
from tokiwa.db.session import session_scope
from tokiwa.detect.engine import get_detection_engine
from tokiwa.llm.audit_ledger import BudgetStatus
from tokiwa.runtime import periodic
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.selfmon import claims
from tokiwa.selfmon.checks import (
    audit_gap_draft,
    audit_gap_reasons,
    audit_seen,
    backlog_cleared,
    backlog_draft,
    backlog_exceeded,
    budget_claim_key,
    budget_draft,
    deception_config_draft,
    deception_key_error,
    plan_budget,
    silent_claim_key,
    silent_draft,
    triage_backlog_status,
)
from tokiwa.selfmon.silence import silent_tokens
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

BACKLOG_CLAIM = claims.key("backlog")
DECEPTION_CLAIM = claims.key("deception_config")
BUDGET_PREFIX = claims.key("budget") + "."
SILENT_PREFIX = claims.key("silent") + "."
SILENT_CLAIM_KEEP_DAYS = 14.0


async def _persist_plain(drafts: list[AlertDraft]) -> None:
    """Persist without a claim (alerts whose duplicates the dedup window is allowed to merge)."""
    if not drafts:
        return
    engine = get_detection_engine()
    async with session_scope() as session:
        created, updated, escalated = await engine.persist(session, drafts)
    await engine.publish(created, updated, escalated)


async def check_silence(now: datetime) -> int:
    cfg = get_settings().selfmon
    raised = 0
    for token in await silent_tokens(now):
        value = {"token": token.name[:128], "last_used": token.last_used.isoformat(), "at": now.isoformat()}
        if await claims.claim_and_raise({silent_claim_key(token): value}, [silent_draft(token, now, cfg)]):
            raised += 1
    await claims.purge_older_than(SILENT_PREFIX, SILENT_CLAIM_KEEP_DAYS)
    return raised


async def check_budget(status: BudgetStatus) -> int:
    cfg = get_settings().selfmon
    if not cfg.budget_thresholds or not status.enforced or status.ratio is None:
        return (
            0  # mock provider / no budget: nothing to report (an earlier episode's claims stay as they are)
        )
    reported = {float(k.removeprefix(BUDGET_PREFIX)) for k in await claims.claimed_keys(BUDGET_PREFIX)}
    fire, rearm = plan_budget(status.ratio, cfg.budget_thresholds, reported, cfg.budget_rearm_margin)
    await claims.release([budget_claim_key(t) for t in rearm])
    if not fire:
        return 0
    # One alert for the highest threshold crossed; the lower ones crossed in the same step are claimed with it.
    values = {
        budget_claim_key(t): {"threshold": t, "ratio": status.ratio, "at": utcnow().isoformat()} for t in fire
    }
    return int(await claims.claim_and_raise(values, [budget_draft(fire[-1], status)]))


async def check_backlog(now: datetime) -> int:
    cfg = get_settings().selfmon
    if not get_settings().triage.auto_triage:
        return 0  # the backlog never drains without the sweep: not a signal
    if cfg.backlog_alert_count <= 0 and cfg.backlog_alert_age_minutes <= 0:
        return 0
    backlog = await triage_backlog_status(now)
    reported = BACKLOG_CLAIM in await claims.claimed_keys(BACKLOG_CLAIM)
    if reported:
        if backlog_cleared(backlog, cfg):
            await claims.release([BACKLOG_CLAIM])
        return 0
    if not backlog_exceeded(backlog, cfg):
        return 0
    value = {"count": backlog.count, "at": now.isoformat()}
    return int(await claims.claim_and_raise({BACKLOG_CLAIM: value}, [backlog_draft(backlog, cfg)]))


async def check_audit(status: BudgetStatus) -> int:
    """Audit rows that could not be written: this process's own ledger, reported when it gets worse."""
    if not status.enforced:
        return 0
    reasons = audit_gap_reasons(status, audit_seen)
    if not reasons:
        return 0
    await _persist_plain([audit_gap_draft(status, reasons=reasons)])
    return 1


async def check_deception_config(now: datetime) -> int:
    """One alert while ``deception.gate_derive_key`` is unusable; re-armed once it works again (or is unset)."""
    error = deception_key_error(get_settings().deception)
    reported = DECEPTION_CLAIM in await claims.claimed_keys(DECEPTION_CLAIM)
    if error is None:
        if reported:
            await claims.release([DECEPTION_CLAIM])
        return 0
    if reported:
        return 0
    value = {"error": error[:300], "at": now.isoformat()}
    return int(await claims.claim_and_raise({DECEPTION_CLAIM: value}, [deception_config_draft(error)]))


async def run_checks(now: datetime | None = None) -> dict[str, int]:
    """One pass of every check; a failing check is logged and does not stop the others. Returns alerts raised."""
    from tokiwa.llm.gateway import budget_status

    now = now or utcnow()
    out: dict[str, int] = {}
    try:
        out["silence"] = await check_silence(now)
    except Exception:
        log.exception("selfmon: silence check failed")
    try:
        status = await budget_status()
    except Exception:
        log.exception("selfmon: budget status failed")
    else:
        for name, fn in (("budget", check_budget), ("audit", check_audit)):
            try:
                out[name] = await fn(status)
            except Exception:
                log.exception("selfmon: %s check failed", name)
    try:
        out["backlog"] = await check_backlog(now)
    except Exception:
        log.exception("selfmon: backlog check failed")
    try:
        out["deception_config"] = await check_deception_config(now)
    except Exception:
        log.exception("selfmon: deception key check failed")
    if any(out.values()):
        log.info("selfmon: raised %s", out)
    return out


@periodic(
    "selfmon.check",
    lambda s: s.selfmon.check_interval_seconds,
    initial_delay=180.0,
    enabled=lambda s: s.selfmon.enabled,
)
async def selfmon_job() -> None:
    await run_checks()
