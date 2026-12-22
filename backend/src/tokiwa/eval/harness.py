"""Evaluation harness: replay a labelled dataset through the real TOKIWA pipeline and collect what it produced.

Flow (``tokiwa eval run``):

1. read the dataset, split ground truth from the events (labels never reach detectors or the LLM);
2. point TOKIWA at a throw-away SQLite DB under ``<out>/work`` and pick the LLM provider (``mock`` or ``live``);
3. start the runtime like the server does (service packages + ``@on_startup`` hooks, no periodic jobs), so
   correlation/triage subscribers registered by other modules take part exactly as in production;
4. feed events in Gate-like batches (1 s windows, <=100 events) in timestamp order, either as fast as possible
   (``speed=0``) or paced (``speed=1`` real time, ``speed=10`` ten times faster). Timestamps are shifted so the
   dataset ends "now" (relative timing — the rhythm features — is preserved);
5. wait for the bus to drain (async triage), then read alerts / incidents / actor sessions / LLM calls back.

The harness works with whatever detectors/enrichers are registered at the time; metrics simply reflect that.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections.abc import Awaitable, Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import select

from tokiwa import runtime
from tokiwa.aidetect.scoring import ablated_signals
from tokiwa.bus import bus
from tokiwa.config import get_settings, reset_settings_cache
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.llm import LLMCallRow
from tokiwa.db.models.telemetry import ActorSessionRow, EventRow
from tokiwa.db.session import create_all, dispose_engine, init_engine, session_scope
from tokiwa.detect.engine import get_detection_engine, reset_detection_engine
from tokiwa.llm import gateway as gw
from tokiwa.pipeline.service import get_enrichers, process_events, reset_enrichers
from tokiwa.schemas.events import Event
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

LLMMode = Literal["mock", "live"]


class EvalError(RuntimeError):
    pass


@dataclass
class ReplayOptions:
    llm: LLMMode = "mock"
    speed: float = 0.0
    batch_window_seconds: float = 1.0
    batch_size: int = 100
    # Default 600 s (mock) / 900 s (live). The mock used to stop after 60 s, which cut late triage results out of
    # larger runs (~200 sessions) and made the numbers depend on machine speed (#174 CI tolerances).
    drain_timeout: float | None = None
    detector_overrides: dict[str, bool] = field(default_factory=dict)
    budget_usd: float | None = None
    max_sleep_seconds: float = 30.0
    # Ablations (#222). ``ablate_signals``: aidetect signals forced to 0 (tokiwa.aidetect.scoring.ablated_signals).
    # ``strip_ua_headers``: remove User-Agent and client-fingerprint headers from the replayed events (input level;
    # this also changes the sessionizer key). Both default to "off" and are then absent from the comparability record.
    ablate_signals: tuple[str, ...] = ()
    strip_ua_headers: bool = False
    # Runs once in the isolated environment after the tables exist and before the first event: what an operator would
    # have configured beforehand (e.g. an allowlist for an authorised scan; ``tokiwa.eval.benign``). Not part of the
    # comparability record: only the benign check uses it.
    setup: Callable[[], Awaitable[None]] | None = None


@dataclass
class RunResults:
    events: list[dict[str, Any]] = field(default_factory=list)  # id, session_id, source_ip
    alerts: list[dict[str, Any]] = field(default_factory=list)
    incidents: list[dict[str, Any]] = field(default_factory=list)
    sessions: list[dict[str, Any]] = field(default_factory=list)
    llm_calls: list[dict[str, Any]] = field(default_factory=list)
    batch_latencies_ms: list[float] = field(default_factory=list)
    batch_sizes: list[int] = field(default_factory=list)
    triage_latencies_s: list[float] = field(default_factory=list)
    triage_latency_source: str = "none"
    replay_seconds: float = 0.0
    drain_seconds: float = 0.0
    detectors_enabled: list[str] = field(default_factory=list)
    detectors_registered: list[str] = field(default_factory=list)
    enrichers: list[str] = field(default_factory=list)
    llm_provider: str = "mock"
    ai_agent_threshold: float = 0.7
    # Sigma file rules actually active in this run (None: sigma module unavailable). A wrong rule directory used to
    # disable every Sigma rule with a single WARNING and change the alert count without a trace (#177).
    sigma_rules_loaded: int | None = None
    sigma_rule_dirs_missing: list[str] = field(default_factory=list)
    # Simulation-time bookkeeping for time-to-first-alert (#238 (5)). Alert / incident timestamps in the DB are wall
    # clock (the replay runs faster than real time), so the harness records, per alert, the dataset time (epoch seconds
    # in the *rebased* frame; ``rebase_shift_s`` converts back to the dataset's own clock) of the batch in which it
    # first appeared and first reached medium+. Resolution: the replay batch (1 s window).
    rebase_shift_s: float = 0.0
    alert_sim_times: dict[str, dict[str, float]] = field(default_factory=dict)
    # Detection / triage / deception knobs in effect (no paths, no secrets): two runs are only comparable when these
    # match (#178).
    settings_snapshot: dict[str, Any] = field(default_factory=dict)
    # ``llm.pricing`` overrides in effect, for the "what would this cost" estimate of mock runs (#176).
    llm_pricing: dict[str, dict[str, float]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------------------- isolation


def _reset_singletons() -> None:
    reset_settings_cache()
    reset_detection_engine()
    reset_enrichers()
    gw.set_gateway(None)
    bus.clear()


@contextmanager
def scoped_env(values: dict[str, str]) -> Iterator[None]:
    """Temporarily set TOKIWA_* env vars and rebuild the process-wide singletons around them."""
    saved = {k: os.environ.get(k) for k in values}
    os.environ.update(values)
    _reset_singletons()
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        _reset_singletons()


def _prepare_work_dir(work_dir: Path, opts: ReplayOptions) -> dict[str, str]:
    work_dir.mkdir(parents=True, exist_ok=True)
    return eval_env(work_dir, opts)


def eval_env(work_dir: Path, opts: ReplayOptions) -> dict[str, str]:
    db_path = work_dir / "eval.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            p.unlink()
    env = {
        "TOKIWA_DATABASE__URL": f"sqlite+aiosqlite:///{db_path}",
        "TOKIWA_SERVER__DATA_DIR": str(work_dir / "data"),
    }
    if opts.llm == "mock":
        env["TOKIWA_LLM__PROVIDER"] = "mock"
    if opts.budget_usd is not None:
        env["TOKIWA_LLM__DAILY_BUDGET_USD"] = str(opts.budget_usd)
    return env


# ---------------------------------------------------------------------------------------- batching


def rebase(events: Sequence[Event], speed: float) -> list[Event]:
    """Sort by time and shift timestamps so the dataset ends now (fast) or starts now (paced)."""
    ordered = sorted(events, key=lambda e: e.timestamp)
    if not ordered:
        return []
    now = utcnow()
    shift = (now - ordered[-1].timestamp) if speed <= 0 else (now - ordered[0].timestamp)
    for e in ordered:
        e.timestamp = e.timestamp + shift
    return ordered


def make_batches(events: Sequence[Event], *, window_seconds: float, max_size: int) -> list[list[Event]]:
    batches: list[list[Event]] = []
    cur: list[Event] = []
    start: datetime | None = None
    for e in events:
        if cur and (
            len(cur) >= max_size or start is None or e.timestamp - start > timedelta(seconds=window_seconds)
        ):
            batches.append(cur)
            cur = []
        if not cur:
            start = e.timestamp
        cur.append(e)
    if cur:
        batches.append(cur)
    return batches


# Header names that feed the client fingerprint / UA-derived signals (aidetect.fingerprints). ``strip_ua_headers``
# removes them (and the User-Agent) from the replayed events; other headers (content-type, authorization, the
# deception canary header ...) stay, so only the UA / client-fingerprint information disappears.
_FINGERPRINT_HEADERS = frozenset(
    {
        "user-agent",
        "accept",
        "accept-language",
        "accept-encoding",
        "connection",
        "dnt",
        "sec-gpc",
        "upgrade-insecure-requests",
        "cache-control",
    }
)
_FINGERPRINT_HEADER_PREFIXES = ("sec-ch-ua", "sec-fetch-", "x-stainless-", "mcp-", "anthropic-", "openai-")


def strip_ua_headers(events: Sequence[Event]) -> int:
    """Remove the UA and client-fingerprint headers from ``events`` in place; returns how many events changed."""
    changed = 0
    for e in events:
        h = e.http
        if h is None:
            continue
        keep = {
            k: v
            for k, v in (h.headers or {}).items()
            if k.lower() not in _FINGERPRINT_HEADERS
            and not k.lower().startswith(_FINGERPRINT_HEADER_PREFIXES)
        }
        if h.user_agent is not None or keep != (h.headers or {}) or h.header_order:
            changed += 1
        h.user_agent = None
        h.headers = keep
        h.header_order = []
    return changed


class _SimTimeRecorder:
    """Per alert: the dataset time of the replay batch in which it first appeared / first reached medium+ (#238 (5)).

    A separate bus queue, drained synchronously right after each ``process_events`` call: the engine publishes
    ``alert.created`` / ``alert.updated`` / ``alert.escalated`` inline, so every payload of the batch is already queued
    when the call returns (deterministic, independent of machine speed — unlike the async correlation / triage
    handlers). Within a batch an alert is dated by the latest of its evidence events that belong to the batch
    (the trigger), else by the batch's last event.
    """

    def __init__(self, queue: asyncio.Queue[tuple[str, Any]]) -> None:
        self.queue = queue
        self.times: dict[str, dict[str, float]] = {}

    def drain(self, batch: Sequence[Event]) -> None:
        in_batch = {e.id: e.timestamp.timestamp() for e in batch}
        fallback = max(in_batch.values(), default=0.0)
        while True:
            try:
                topic, payload = self.queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            if topic not in ("alert.created", "alert.updated", "alert.escalated"):
                continue
            aid = getattr(payload, "id", None) or (payload.get("id") if isinstance(payload, dict) else None)
            sev = getattr(payload, "severity", None) or (
                payload.get("severity") if isinstance(payload, dict) else None
            )
            evidence = getattr(payload, "evidence_event_ids", None) or []
            if not aid:
                continue
            hits = [in_batch[i] for i in evidence if i in in_batch]
            when = max(hits) if hits else fallback
            row = self.times.setdefault(str(aid), {})
            row.setdefault("first", when)
            if "medium_plus" not in row and str(sev) in ("medium", "high", "critical"):
                row["medium_plus"] = when


# ---------------------------------------------------------------------------------------- observer


class _TriageObserver:
    """Watches bus traffic (same stream the SSE endpoint relays) to time alert -> triage."""

    def __init__(self) -> None:
        self.created: dict[str, float] = {}
        self.triaged: dict[str, float] = {}

    def handle(self, topic: str, payload: Any) -> None:
        if not topic.startswith(("alert.", "incident.")):
            return
        oid = payload.get("id") if isinstance(payload, dict) else getattr(payload, "id", None)
        if not oid:
            return
        key = f"{topic.split('.', 1)[0]}:{oid}"
        now = time.perf_counter()
        if topic.endswith(".created"):
            self.created.setdefault(key, now)
        triage = payload.get("triage") if isinstance(payload, dict) else getattr(payload, "triage", None)
        if triage is not None:
            self.triaged.setdefault(key, now)

    async def consume(self, q: asyncio.Queue[tuple[str, Any]]) -> None:
        while True:
            topic, payload = await q.get()
            try:
                self.handle(topic, payload)
            except Exception:
                log.exception("observer failed on %s", topic)

    def latencies(self) -> list[float]:
        return [self.triaged[k] - self.created[k] for k in self.triaged if k in self.created]


# ---------------------------------------------------------------------------------------- replay


def settings_snapshot(settings: Any) -> dict[str, Any]:
    """The settings that change what the pipeline produces for a given dataset (thresholds, windows, decoys).

    Paths (``sigma_rule_dirs``) are machine specific and are covered by ``sigma_rules_loaded`` instead;
    ``disabled_detectors`` is covered by ``detectors_enabled``; ``max_concurrent`` only changes scheduling.
    """
    return {
        "detection": settings.detection.model_dump(
            mode="json", exclude={"sigma_rule_dirs", "disabled_detectors"}
        ),
        "triage": settings.triage.model_dump(mode="json", exclude={"max_concurrent"}),
        "deception": settings.deception.model_dump(mode="json"),
    }


def _record_sigma_status(res: RunResults) -> None:
    """Read the Sigma rule store now: the engine (and its store) is reset when the eval env is torn down."""
    try:
        from tokiwa.detect.sigma.loader import SIGMA_DETECTOR_ID, get_rule_store
    except Exception:  # pragma: no cover - sigma module missing/broken
        log.exception("sigma module unavailable during eval")
        return
    if SIGMA_DETECTOR_ID not in res.detectors_registered:
        return
    store = get_rule_store()
    try:
        rules = store.rules()
    except Exception:
        log.exception("could not read the Sigma rule store during eval")
        return
    res.sigma_rules_loaded = sum(1 for r in rules if r.origin == "file")
    res.sigma_rule_dirs_missing = list(store.missing_dirs)
    if SIGMA_DETECTOR_ID not in res.detectors_enabled:
        return
    if res.sigma_rule_dirs_missing:
        res.notes.append(
            "sigma rule dir(s) not found: "
            + ", ".join(res.sigma_rule_dirs_missing)
            + " (detection.sigma_rule_dirs); alert counts are not comparable with runs that loaded the rules"
        )
    if res.sigma_rules_loaded == 0:
        res.notes.append("sigma detector enabled but 0 Sigma file rules loaded")


async def _start_services() -> list[str]:
    """Like ``runtime.start(run_jobs=False)`` but one failing hook does not abort the evaluation."""
    runtime.load_service_packages()
    failures: list[str] = []
    hooks = getattr(runtime, "_startup", None)
    if hooks is None:  # pragma: no cover - runtime API changed
        await runtime.start(run_jobs=False)
        return failures
    for hook in list(hooks):
        try:
            await hook()
        except Exception as exc:
            log.exception("startup hook %r failed during eval", hook)
            failures.append(
                f"startup hook {getattr(hook, '__qualname__', hook)} failed: {type(exc).__name__}: {exc}"
            )
    return failures


def _row(row: Any) -> dict[str, Any]:
    return {c.key: getattr(row, c.key) for c in row.__table__.columns}


async def _collect(results: RunResults) -> None:
    async with session_scope() as s:
        rows = (await s.execute(select(EventRow.id, EventRow.session_id, EventRow.source_ip))).all()
        results.events = [{"id": r[0], "session_id": r[1], "source_ip": r[2]} for r in rows]
        results.alerts = [_row(r) for r in (await s.execute(select(AlertRow))).scalars()]
        results.incidents = [_row(r) for r in (await s.execute(select(IncidentRow))).scalars()]
        results.sessions = [_row(r) for r in (await s.execute(select(ActorSessionRow))).scalars()]
        calls = (await s.execute(select(LLMCallRow))).scalars()
        results.llm_calls = [
            {k: v for k, v in _row(r).items() if k not in ("request_redacted", "response_text")}
            for r in calls
        ]


async def replay(events: Sequence[Event], work_dir: Path, opts: ReplayOptions | None = None) -> RunResults:
    """Replay label-free ``events`` through the pipeline in an isolated environment and return raw results."""
    opts = opts or ReplayOptions()
    env = await asyncio.to_thread(_prepare_work_dir, work_dir, opts)
    with scoped_env(env):
        return await _replay_inner(list(events), opts)


async def _replay_inner(events: list[Event], opts: ReplayOptions) -> RunResults:
    settings = get_settings()
    res = RunResults(
        ai_agent_threshold=settings.detection.ai_agent_threshold,
        settings_snapshot=settings_snapshot(settings),
        llm_pricing={k: dict(v) for k, v in settings.llm.pricing.items()},
    )
    provider = gw.build_provider(settings)
    res.llm_provider = provider.name
    if opts.llm == "live" and provider.name == "mock":
        raise EvalError(
            "--llm live requested but no LLM provider is configured "
            "(set ANTHROPIC_API_KEY or TOKIWA_LLM__OPENAI_BASE_URL); refusing to fall back to mock silently"
        )
    gw.set_gateway(gw.LLMGateway(provider=provider, settings=settings))

    if opts.strip_ua_headers:
        res.notes.append(
            f"strip_ua_headers: User-Agent and client-fingerprint headers removed from {strip_ua_headers(events)} "
            "replayed event(s) (the sessionizer key changes too)"
        )
    if opts.ablate_signals:
        res.notes.append("ablated aidetect signals (forced to 0): " + ", ".join(sorted(opts.ablate_signals)))
    init_engine()
    try:
        await create_all()
        if opts.setup is not None:
            await opts.setup()
        with ablated_signals(opts.ablate_signals):
            await _run_pipeline(events, opts, res)
    finally:
        await dispose_engine()
    return res


async def _run_pipeline(events: list[Event], opts: ReplayOptions, res: RunResults) -> None:
    res.notes.extend(await _start_services())
    engine = get_detection_engine()
    engine.load()
    engine.overrides.update(opts.detector_overrides)
    res.detectors_registered = sorted(engine.all_detectors())
    res.detectors_enabled = sorted(d.id for d in engine.enabled_detectors())
    res.enrichers = [e.id for e in get_enrichers()]
    if not res.detectors_enabled:
        res.notes.append("no detectors enabled: every detection metric will be 0")
    _record_sigma_status(res)

    observer = _TriageObserver()
    queue = bus.listen(maxsize=1_000_000)
    consumer = asyncio.create_task(observer.consume(queue))
    sim_queue = bus.listen(maxsize=1_000_000)
    recorder = _SimTimeRecorder(sim_queue)
    try:
        first_ts = min((e.timestamp for e in events), default=None)
        ordered = rebase(events, opts.speed)
        if first_ts is not None and ordered:
            res.rebase_shift_s = (ordered[0].timestamp - first_ts).total_seconds()
        batches = make_batches(ordered, window_seconds=opts.batch_window_seconds, max_size=opts.batch_size)
        started = time.perf_counter()
        prev: datetime | None = None
        for batch in batches:
            if opts.speed > 0 and prev is not None:
                gap = (batch[0].timestamp - prev).total_seconds() / opts.speed
                await asyncio.sleep(min(max(gap, 0.0), opts.max_sleep_seconds))
            prev = batch[0].timestamp
            t0 = time.perf_counter()
            await process_events(batch)
            recorder.drain(batch)
            res.batch_latencies_ms.append((time.perf_counter() - t0) * 1000)
            res.batch_sizes.append(len(batch))
            await asyncio.sleep(0)  # let bus subscribers make progress, like a live server would
        res.replay_seconds = time.perf_counter() - started
        timeout = opts.drain_timeout or (900.0 if opts.llm == "live" else 600.0)
        t0 = time.perf_counter()
        try:
            await bus.drain(timeout=timeout)
        except TimeoutError:
            res.notes.append(f"bus did not drain within {timeout:.0f}s; late triage results are missing")
        res.drain_seconds = time.perf_counter() - t0
        await asyncio.sleep(0)
    finally:
        bus.unlisten(sim_queue)
        res.alert_sim_times = recorder.times
        bus.unlisten(queue)
        while not queue.empty():
            observer.handle(*queue.get_nowait())
        consumer.cancel()
        try:
            await runtime.stop()
        except Exception:
            log.exception("runtime.stop failed during eval")

    await _collect(res)
    lat = observer.latencies()
    if lat:
        res.triage_latencies_s, res.triage_latency_source = lat, "bus"
    else:
        fallback = [
            (a["updated_at"] - a["created_at"]).total_seconds()
            for a in res.alerts
            if a.get("triage") and a.get("updated_at") and a.get("created_at")
        ]
        if fallback:
            res.triage_latencies_s, res.triage_latency_source = fallback, "db_updated_at"
