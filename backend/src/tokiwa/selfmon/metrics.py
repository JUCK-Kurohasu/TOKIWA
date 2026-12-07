"""Prometheus text exposition (format 0.0.4) of TOKIWA's own health, written by hand (no client library dependency).

Rules this module keeps:

* **No secret is ever a label or a value**: sensors appear by the token *name* an admin chose, never by the token
  value, its hash or its prefix. Label values are escaped (backslash, double quote, newline).
* A section that fails to read (database trouble) is skipped and shown as ``tokiwa_scrape_error{section=...} 1``; the
  rest of the page is still served, because "the database is slow" is exactly when the numbers are wanted.
* Counters under ``tokiwa_ingest_*`` are **per worker process** and restart at 0 with the process; use ``rate()`` /
  ``increase()``, which handle resets, and with several workers sum over all of them.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import func, select

from tokiwa import __version__
from tokiwa.db.models.notify_outbox import NotifyOutboxRow
from tokiwa.db.session import session_scope
from tokiwa.selfmon import counters
from tokiwa.selfmon.silence import live_sensor_tokens, silent_tokens
from tokiwa.util import ensure_utc, utcnow

log = logging.getLogger(__name__)

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
Sample = tuple[dict[str, str], float]


def escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


def _fmt(value: float) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if float(value).is_integer() and abs(value) < 1e15:
        return str(int(value))
    return repr(float(value))


class Page:
    def __init__(self) -> None:
        self._lines: list[str] = []

    def add(self, name: str, help_: str, type_: str, samples: Iterable[Sample]) -> None:
        rows = [(labels, v) for labels, v in samples if not math.isnan(v) and not math.isinf(v)]
        if not rows:
            return
        self._lines.append(f"# HELP {name} {help_}")
        self._lines.append(f"# TYPE {name} {type_}")
        for labels, v in rows:
            if labels:
                inner = ",".join(f'{k}="{escape_label(str(val))}"' for k, val in sorted(labels.items()))
                self._lines.append(f"{name}{{{inner}}} {_fmt(v)}")
            else:
                self._lines.append(f"{name} {_fmt(v)}")

    def gauge(self, name: str, help_: str, value: float | None, labels: dict[str, str] | None = None) -> None:
        if value is not None:
            self.add(name, help_, "gauge", [(labels or {}, float(value))])

    def text(self) -> str:
        return "\n".join(self._lines) + "\n"


async def _outbox_counts() -> dict[str, int]:
    from tokiwa.notify.outbox import UNREACHED

    async with session_scope() as session:
        rows = (
            await session.execute(
                select(NotifyOutboxRow.status, func.count())
                .where(NotifyOutboxRow.status.in_(UNREACHED))
                .group_by(NotifyOutboxRow.status)
            )
        ).all()
    found = {str(s): int(n) for s, n in rows}
    return {s: found.get(s, 0) for s in UNREACHED}


def _ts(value: Any) -> float | None:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None
    if isinstance(value, datetime):
        return ensure_utc(value).timestamp()
    return None


async def render() -> str:
    """The whole page. Reads the database; never raises (a failing section becomes ``tokiwa_scrape_error``)."""
    page = Page()
    errors: list[str] = []
    now = utcnow()
    page.gauge("tokiwa_info", "Build information (value is always 1).", 1, {"version": __version__})

    page.add(
        "tokiwa_ingest_batches_total",
        "Ingest batches by result since this worker started (per worker).",
        "counter",
        [
            ({"result": r}, float(counters.get(c)))
            for r, c in (
                ("accepted", counters.INGEST_BATCHES_ACCEPTED),
                ("throttled", counters.INGEST_BATCHES_THROTTLED),
                ("storage_error", counters.INGEST_BATCHES_STORAGE_ERROR),
                ("reserved_dataset", counters.INGEST_BATCHES_RESERVED),
            )
        ],
    )
    page.add(
        "tokiwa_ingest_events_total",
        "Ingested events since this worker started (per worker).",
        "counter",
        [
            ({"result": "accepted"}, float(counters.get(counters.INGEST_EVENTS_ACCEPTED))),
            ({"result": "duplicate"}, float(counters.get(counters.INGEST_EVENTS_DUPLICATE))),
        ],
    )
    page.add(
        "tokiwa_ingest_heartbeats_total",
        "Agent heartbeats received since this worker started (per worker).",
        "counter",
        [({}, float(counters.get(counters.INGEST_HEARTBEATS)))],
    )

    try:
        from tokiwa.selfmon.checks import triage_backlog_status

        b = await triage_backlog_status(now)
        page.gauge(
            "tokiwa_triage_backlog_alerts", "Alerts of the last 24 h without a triage verdict.", b.count
        )
        page.gauge(
            "tokiwa_triage_backlog_oldest_age_seconds",
            "Age of the oldest alert without a triage verdict (0 when none).",
            b.oldest_age_seconds or 0.0,
        )
    except Exception:
        log.exception("metrics: triage backlog failed")
        errors.append("triage")

    try:
        from tokiwa.llm.gateway import budget_status

        s = await budget_status()
        page.gauge("tokiwa_llm_budget_usd", "llm.daily_budget_usd (0 = none).", s.budget_usd)
        page.gauge("tokiwa_llm_spent_usd", "LLM spend in the last 24 hours.", s.spent_usd)
        page.gauge("tokiwa_llm_budget_ratio", "Spend / budget (absent when no budget is enforced).", s.ratio)
        page.gauge("tokiwa_llm_budget_enforced", "1 when the budget is enforced.", 1.0 if s.enforced else 0.0)
        page.gauge(
            "tokiwa_llm_audit_db_ok",
            "0 when the spend could not be read from the database.",
            1.0 if s.db_ok else 0.0,
        )
        page.gauge(
            "tokiwa_llm_audit_rows_pending",
            "LLM audit rows waiting to be written (this worker).",
            s.pending_audit_rows,
        )
        page.add(
            "tokiwa_llm_audit_rows_dropped_total",
            "LLM audit rows given up on since this worker started (this worker).",
            "counter",
            [({}, float(s.dropped_audit_rows))],
        )
    except Exception:
        log.exception("metrics: llm budget failed")
        errors.append("llm")

    try:
        out = await _outbox_counts()
        page.add(
            "tokiwa_notify_outbox_unreached",
            "Notifications that did not reach a channel, by outbox status.",
            "gauge",
            [({"status": st}, float(n)) for st, n in out.items()],
        )
    except Exception:
        log.exception("metrics: notify outbox failed")
        errors.append("notify_outbox")

    try:
        tokens, _gates = await live_sensor_tokens()
        silent = await silent_tokens(now)
        page.gauge("tokiwa_sensors_silent", "Sensor tokens currently reported as silent.", len(silent))
        page.add(
            "tokiwa_sensor_last_seen_timestamp_seconds",
            "Unix time a live ingest / gate token (by name) was last used. Alert in Prometheus on time() minus this.",
            "gauge",
            [({"token": t.name}, t.last_used.timestamp()) for t in tokens],
        )
    except Exception:
        log.exception("metrics: sensors failed")
        errors.append("sensors")

    try:
        from tokiwa.retention.purge import load_state

        last = (await load_state()).get("last_run") or {}
        if not last.get("dry_run"):
            page.gauge(
                "tokiwa_retention_last_run_timestamp_seconds",
                "Unix time the last retention purge finished.",
                _ts(last.get("finished_at")),
            )
    except Exception:
        log.exception("metrics: retention failed")
        errors.append("retention")

    try:
        from tokiwa.api.routes.readiness import collect_checks

        checks = await collect_checks()
        ok: list[Sample] = []
        for name, c in checks.items():
            if c.get("status") in ("ok", "degraded"):
                ok.append(({"check": name}, 1.0 if c["status"] == "ok" else 0.0))
        page.add(
            "tokiwa_ready_check_ok",
            "Readiness checks of /api/v1/health/ready: 1 ok, 0 degraded (unknown checks are left out).",
            "gauge",
            ok,
        )
        page.gauge(
            "tokiwa_ready",
            "1 when no readiness check is degraded.",
            0.0 if any(c.get("status") == "degraded" for c in checks.values()) else 1.0,
        )
    except Exception:
        log.exception("metrics: readiness failed")
        errors.append("readiness")

    page.add(
        "tokiwa_scrape_error",
        "1 for a section that could not be read during this scrape.",
        "gauge",
        [({"section": e}, 1.0) for e in errors],
    )
    return page.text()
