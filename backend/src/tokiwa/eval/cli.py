"""``tokiwa eval`` — evaluation harness.

    tokiwa eval run --dataset eval/datasets/lab-mini.jsonl [--llm mock|live] [--out eval/runs/<ts>]
                    [--compare eval/runs/<prev>] [--fail-on-regression] [--allow-mismatch]
    tokiwa eval compare <run-or-metrics.json> <previous-run-or-metrics.json> [--fail-on-regression]
                        [--allow-mismatch]
    tokiwa eval import-artex <artex traffic> --out eval/datasets/artex-<name>.jsonl [--host gate]
                             [--since T] [--until T] [--split-gap-minutes 30]
    tokiwa eval info <dataset.jsonl>
    tokiwa eval multiseed --profile ci --seeds 7-11 [--benign-ratio R] [--jobs N] [--out DIR]
    tokiwa eval sweep-ratio [--ratio 0.5 --ratio 0.9 ...] [--attack-mix ...] [--seed 7] [--out DIR]
    tokiwa eval ablate --dataset <ds.jsonl> [--variant NAME ...] [--jobs N] [--out DIR]

``--llm live`` calls the configured real LLM (cost!). It requires an explicit ``--budget-usd`` which becomes the
daily budget of the throw-away eval database, i.e. a hard cap for this run. A live run also replays at most
``--max-sessions`` sessions (default 60, profile-stratified; ``--max-sessions 0`` lifts the cap): a bigger dataset
is sampled, not sent whole. Nothing in CI uses ``--llm live``.

Exit codes with ``--fail-on-regression``: 1 = regression, 3 = the two runs are not comparable (different dataset,
LLM provider, detectors, Sigma rules, thresholds or batching; see ``report.comparability_mismatches``) — pass
``--allow-mismatch`` to compare them anyway.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from pathlib import Path

import typer

from tokiwa.eval.artex import (
    DEFAULT_SOURCE_IP,
    ArtexImportError,
    ImportStats,
    import_artex,
    parse_time_bound,
)
from tokiwa.eval.dataset import dataset_summary, read_dataset, write_dataset
from tokiwa.eval.harness import EvalError, ReplayOptions
from tokiwa.eval.report import (
    compare_runs,
    comparison_exit_code,
    comparison_summary,
    load_metrics,
    run_evaluation,
)
from tokiwa.util import utcnow

# Session cap of a live-LLM run unless --max-sessions says otherwise (cost control; the budget is the hard stop).
LIVE_DEFAULT_MAX_SESSIONS = 60

app = typer.Typer(
    help="Evaluation harness: replay labelled datasets through the pipeline and score them",
    no_args_is_help=True,
)


def default_runs_dir() -> Path:
    """``eval/runs`` at the repository root whether invoked from the root or from ``backend/``."""
    for base in (Path("eval"), Path("../eval")):
        if base.is_dir():
            return base / "runs"
    return Path("eval/runs")


def _rate(intervals: dict[str, dict[str, object]], path: str) -> str:
    """``5/5 [95% CI 0.478-1]*`` (``*`` = n < 30, reference only)."""
    iv = intervals.get(path)
    if not iv or not iv.get("n"):
        return "-"
    star = "*" if iv.get("reference_only") else ""
    return f"{iv['x']}/{iv['n']} [95% CI {iv['ci_low']:.3g}-{iv['ci_high']:.3g}]{star}"


def _rs(rs: dict[str, object]) -> str:
    """``rate_summary`` dict -> "0.67 (4/6) [0.22-0.96]*"."""
    if not rs.get("n"):
        return "-"
    low, high = rs.get("ci_low"), rs.get("ci_high")
    ci = f" [{low}-{high}]" if low is not None else ""
    return f"{rs.get('value')} ({rs['x']}/{rs['n']}){ci}{'*' if rs.get('reference_only') else ''}"


def _overrides(enable: list[str], disable: list[str]) -> dict[str, bool]:
    out = dict.fromkeys(enable, True)
    out.update(dict.fromkeys(disable, False))
    return out


@app.command("run")
def run(
    dataset: Path = typer.Option(
        ..., "--dataset", "-d", exists=True, dir_okay=False, help="Labelled JSONL dataset"
    ),
    llm: str = typer.Option(
        "mock", "--llm", help="mock (offline, free) or live (configured provider, costs money)"
    ),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Run directory (default eval/runs/<UTC timestamp>)"
    ),
    compare: Path | None = typer.Option(
        None, "--compare", help="Previous run dir or metrics.json to diff against"
    ),
    fail_on_regression: bool = typer.Option(
        False, help="Exit 1 when --compare finds a regression (3 when the runs are not comparable)"
    ),
    allow_mismatch: bool = typer.Option(
        False, help="Give a regression verdict even when the runs differ in dataset/LLM/detectors/settings"
    ),
    speed: float = typer.Option(0.0, help="0 = as fast as possible, 1 = real time, 10 = 10x faster"),
    batch_size: int = typer.Option(100, help="Max events per ingest batch (Gate default 100)"),
    enable_detector: list[str] = typer.Option([], "--enable-detector", help="Force-enable a detector id"),
    disable_detector: list[str] = typer.Option([], "--disable-detector", help="Force-disable a detector id"),
    budget_usd: float | None = typer.Option(None, help="Required with --llm live: hard USD cap for this run"),
    max_sessions: int | None = typer.Option(
        None,
        help="Replay at most this many sessions (profile-stratified sample; 0 = no cap). "
        f"Default: no cap with --llm mock, {LIVE_DEFAULT_MAX_SESSIONS} with --llm live",
    ),
    sample_seed: int = typer.Option(0, help="Seed of the --max-sessions sample"),
    keep_work: bool = typer.Option(False, help="Keep the throw-away eval DB under <out>/work"),
    as_json: bool = typer.Option(False, "--json", help="Print metrics JSON instead of a summary"),
    drain_timeout: float | None = typer.Option(
        None, help="Seconds to wait for queued triage after the replay (default 600 mock / 900 live)"
    ),
) -> None:
    """Replay a dataset through enrich -> detect -> correlate -> triage and write metrics.json + report.md."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    if llm not in ("mock", "live"):
        raise typer.BadParameter("--llm must be mock or live")
    if llm == "live" and budget_usd is None:
        typer.echo(
            "--llm live calls a paid API: pass --budget-usd <cap> to confirm the spending limit", err=True
        )
        raise typer.Exit(2)
    if max_sessions is None and llm == "live":
        max_sessions = LIVE_DEFAULT_MAX_SESSIONS
        typer.echo(f"live run: replaying at most {max_sessions} sessions (--max-sessions 0 lifts the cap)")
    out_dir = out or default_runs_dir() / utcnow().strftime("%Y%m%dT%H%M%SZ")
    opts = ReplayOptions(
        llm=llm,  # type: ignore[arg-type]
        speed=speed,
        batch_size=batch_size,
        detector_overrides=_overrides(enable_detector, disable_detector),
        budget_usd=budget_usd,
        drain_timeout=drain_timeout,
    )
    try:
        doc = asyncio.run(
            run_evaluation(
                dataset,
                out_dir,
                opts,
                compare=compare,
                keep_work=keep_work,
                max_sessions=max_sessions or None,
                sample_seed=sample_seed,
            )
        )
    except EvalError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    m = doc["metrics"]
    if as_json:
        typer.echo(json.dumps(m, ensure_ascii=False, indent=2, default=str))
    else:
        ivs = m.get("intervals") or {}
        typer.echo(f"report: {out_dir / 'report.md'}")
        typer.echo(
            "attack sessions detected (medium+) "
            + _rate(ivs, "detection.attack_session_rate_medium_plus")
            + ", any severity "
            + _rate(ivs, "detection.attack_session_rate")
        )
        typer.echo(
            "benign session FPR (medium+) "
            + _rate(ivs, "detection.benign_session_fpr_medium_plus")
            + ", any severity "
            + _rate(ivs, "detection.benign_session_fpr")
            + f"; alerts {m['alerts']['total']} (precision {m['alerts']['precision']}, "
            f"{m['alerts'].get('attributed_by_ip_fallback', 0)} via source-IP fallback)"
        )
        gens = m.get("by_generator") or {}
        hold = (gens.get("holdout") or {}).get("ai_recall") or {}
        if hold.get("n"):
            typer.echo(f"AI recall on holdout profiles (primary, #174) {_rs(hold)}")
        typer.echo(
            "AI attribution (all profiles) precision "
            + _rate(ivs, "ai_attribution.precision")
            + ", recall "
            + _rate(ivs, "ai_attribution.recall")
            + f", AUC {m['ai_attribution']['auc']}, attack-only AUC {m['ai_attribution'].get('auc_attack_only')}"
        )
        camp = (m.get("campaigns") or {}).get("overall") or {}
        if camp.get("campaigns"):
            t = camp["time_to_first_medium_s"]
            typer.echo(
                f"campaigns detected (medium+) {_rs(camp['detected_medium_plus'])}; time to first medium+ alert "
                f"(dataset time, n={t['n']}) median {t['median']} s, p90 {t['p90']} s"
            )
        if any(iv.get("reference_only") for iv in ivs.values()):
            typer.echo("(*) n < 30: reference value only — read the 95% interval, not the point value")
        cost = m["cost"]
        if cost.get("provider") == "mock":
            typer.echo(
                f"LLM: mock provider = rule-based fallback; LLM agreement/triage values are NOT LLM quality. "
                f"calls {cost['llm_calls']}, actual $0, ~${cost.get('estimated_cost_usd')} if live "
                "(estimated tokens x price table)"
            )
        else:
            typer.echo(f"LLM ({cost.get('provider')}): calls {cost['llm_calls']} cost ${cost['cost_usd']}")
        for note in m["pipeline"]["notes"]:
            typer.echo(f"note: {note}")
    cmp_doc = doc.get("comparison")
    if cmp_doc:
        for line in comparison_summary(cmp_doc, allow_mismatch=allow_mismatch):
            typer.echo(line)
        code = comparison_exit_code(
            cmp_doc, fail_on_regression=fail_on_regression, allow_mismatch=allow_mismatch
        )
        if code:
            raise typer.Exit(code)


@app.command("compare")
def compare_cmd(
    current: Path = typer.Argument(..., exists=True, help="Run dir or metrics.json"),
    previous: Path = typer.Argument(..., exists=True, help="Baseline run dir or metrics.json"),
    fail_on_regression: bool = typer.Option(
        False, help="Exit 1 when a regression is found (3 when the runs are not comparable)"
    ),
    allow_mismatch: bool = typer.Option(
        False, help="Give a regression verdict even when the runs differ in dataset/LLM/detectors/settings"
    ),
) -> None:
    """Diff the key metrics of two runs (after checking that they are comparable)."""
    result = compare_runs(load_metrics(current), load_metrics(previous))
    for d in result["deltas"]:
        if d["status"] != "n/a":
            typer.echo(f"{d['status']:10s} {d['metric']:48s} {d['previous']} -> {d['current']}")
    for line in comparison_summary(result, allow_mismatch=allow_mismatch):
        typer.echo(line)
    code = comparison_exit_code(result, fail_on_regression=fail_on_regression, allow_mismatch=allow_mismatch)
    if code:
        raise typer.Exit(code)


@app.command("import-artex")
def import_artex_cmd(
    source: Path = typer.Argument(
        ...,
        exists=True,
        help="traffic.json / extracted task archive dir / evidence .zip / index.sqlite / API dump",
    ),
    out: Path = typer.Option(..., "--out", "-o", help="Output dataset JSONL"),
    host: str | None = typer.Option(None, help="Only exchanges for this target host (e.g. the lab Gate)"),
    session: str | None = typer.Option(None, help="Session label (default artex:<host>)"),
    source_ip: str = typer.Option(
        DEFAULT_SOURCE_IP, help="Synthetic source IP (ARTEX does not record its own)"
    ),
    since: str | None = typer.Option(
        None, help="Keep exchanges at/after this time (unix seconds or ISO 8601; UTC if no offset)"
    ),
    until: str | None = typer.Option(None, help="Keep exchanges at/before this time (same formats)"),
    split_gap_minutes: float | None = typer.Option(
        None,
        help="Start a new session (own label #n and source IP) after this many silent minutes, per host. "
        "ARTEX archives are per host, so separate tasks would otherwise merge into one session",
    ),
) -> None:
    """Convert ARTEX recorded traffic into a labelled dataset (actor=ai_agent) for `tokiwa eval run`."""
    stats = ImportStats()
    try:
        events = import_artex(
            source,
            source_ip=source_ip,
            session=session,
            host=host,
            since=parse_time_bound(since) if since else None,
            until=parse_time_bound(until) if until else None,
            split_gap_seconds=split_gap_minutes * 60 if split_gap_minutes else None,
            stats=stats,
        )
    except (ArtexImportError, ValueError, OSError) as exc:
        typer.echo(f"import failed: {exc}", err=True)
        raise typer.Exit(2) from exc
    if not events:
        for line in _empty_import_hints(stats, host):
            typer.echo(line, err=True)
        raise typer.Exit(1)
    meta = {
        "mode": "artex-import",
        "source": str(source),
        "host": host,
        "since": since,
        "until": until,
        "split_gap_minutes": split_gap_minutes,
        "timing": "approx (1 s resolution, response-completion time)",
    }
    write_dataset(out, events, meta)
    typer.echo(f"imported {len(events)} exchange(s) in {len(stats.sessions)} session(s) -> {out}")
    for label, count in sorted(stats.sessions.items()):
        typer.echo(f"  {label}: {count}")
    typer.echo(
        "note: ARTEX timestamps are approximate; rhythm (gap/burst) features of this data are importer artefacts"
    )


def _empty_import_hints(stats: ImportStats, host: str | None) -> list[str]:
    """Different causes need different advice: nothing recorded vs. a filter that removed everything."""
    if stats.read == 0:
        return [
            "no exchanges found in the ARTEX source.",
            "hint: ARTEX records target traffic only while traffic recording is ON (system setting "
            "traffic_capture, default OFF; LLM records: llm_record). It may have been OFF during the task — "
            "enable it before creating the task (docs/purple-team.md §2).",
        ]
    if stats.after_host == 0:
        seen = ", ".join(f"{h} ({n})" for h, n in stats.hosts_seen.most_common(10))
        return [f"no exchanges for --host {host!r}; hosts in the source: {seen}"]
    lines = ["no exchanges inside --since/--until"]
    if stats.first_ts is not None and stats.last_ts is not None:
        lines.append(f"source covers {_utc(stats.first_ts)} .. {_utc(stats.last_ts)} (UTC, response times)")
    if stats.no_timestamp:
        lines.append(f"{stats.no_timestamp} exchange(s) had no timestamp and were dropped by the time filter")
    return lines


def _utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds")


@app.command("info")
def info(dataset: Path = typer.Argument(..., exists=True, dir_okay=False)) -> None:
    """Print a dataset summary (events / sessions by profile and attack label)."""
    typer.echo(json.dumps(dataset_summary(read_dataset(dataset)), ensure_ascii=False, indent=2))


@app.command("sweep")
def sweep_cmd(
    param: str | None = typer.Option(None, "--param", help="AgentKnobs field to vary (e.g. parallelism)"),
    value: list[str] = typer.Option([], "--value", help="Values to try (repeatable; default: KNOB_SWEEPS)"),
    all_knobs: bool = typer.Option(False, "--all", help="Every knob with its default values"),
    fixed: list[str] = typer.Option(
        [], "--set", help="knob=value applied to every point too (combined perturbations; repeatable)"
    ),
    sessions: int = typer.Option(30, help="ai_agent sessions per point (>= 30 for a usable interval)"),
    seed: int = typer.Option(7, help="Random seed (same for every point)"),
    out: Path | None = typer.Option(None, "--out", "-o", help="Output dir (default eval/runs/sweep-<UTC>)"),
) -> None:
    """Sensitivity of AI attribution to one behaviour of the ai_agent script at a time (#174)."""
    from tokiwa.eval.sweep import default_params, parse_fixed, run_sweep

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    try:
        params = default_params(param, value, all_knobs)
        fixed_knobs = parse_fixed(fixed)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    out_dir = out or default_runs_dir() / f"sweep-{utcnow().strftime('%Y%m%dT%H%M%SZ')}"
    asyncio.run(run_sweep(params, sessions=sessions, seed=seed, out_dir=out_dir, fixed=fixed_knobs))
    typer.echo((out_dir / "sweep.md").read_text(encoding="utf-8"))


@app.command("check-tolerances")
def check_tolerances_cmd(
    run: Path = typer.Argument(..., exists=True, help="Run directory or its metrics.json"),
    print_measured: bool = typer.Option(
        False,
        "--print-measured",
        help="Print the run's counts as MEASURED / MEASURED_CAMPAIGNS tables (to refresh the floors)",
    ),
) -> None:
    """Compare a run of the CI dataset (--profile ci) with the per-profile and campaign tolerances; exit 1 on a violation."""
    from tokiwa.eval.tolerances import check, measured_campaigns, measured_table

    path = run / "metrics.json" if run.is_dir() else run
    doc = json.loads(path.read_text(encoding="utf-8"))
    if print_measured:
        metrics = doc.get("metrics", doc)
        typer.echo("# MEASURED (judged AI, detected medium+, sessions)")
        for profile, counts in measured_table(metrics).items():
            typer.echo(f'    "{profile}": {counts},')
        typer.echo("# MEASURED_CAMPAIGNS (campaigns with a medium+ alert, campaigns)")
        for key, pair in measured_campaigns(metrics).items():
            typer.echo(f'    "{key}": {pair},')
        return
    problems = check(doc.get("metrics", doc))
    for p in problems:
        typer.echo(f"FAIL {p}")
    if problems:
        raise typer.Exit(1)
    typer.echo("tolerances: ok")


@app.command("benign-check")
def benign_check_cmd(
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Work directory for the throw-away eval DB (default: a temporary directory)"
    ),
    max_proposals: int | None = typer.Option(
        None, "--max-proposals", help="Override the recorded baseline for the total number of proposals"
    ),
    strict: bool = typer.Option(
        False, "--strict", help="Demand zero block_ip proposals even for the documented known gaps"
    ),
) -> None:
    """Replay the benign corpus (mock LLM): zero block_ip proposals (documented known gaps aside), total under the baseline.

    ADR-0012 S1 / #210 (1): the authorised-scan scenario declares its allowlist first, like an operator. Exit 1 on a
    violation. Takes well under a minute; needs no network and no API key.
    """
    import tempfile

    from tokiwa.eval import benign

    limit = benign.BASELINE_MAX_PROPOSALS if max_proposals is None else max_proposals
    with tempfile.TemporaryDirectory(prefix="tokiwa-benign-") as tmp:
        work = out or Path(tmp)
        run_result = asyncio.run(benign.run_benign(work))
    typer.echo(benign.summary(run_result))
    problems = benign.check(run_result, max_proposals=limit, strict=strict)
    for p in problems:
        typer.echo(f"FAIL {p}")
    if problems:
        raise typer.Exit(1)
    n_known = len(benign.known_gaps(run_result)) if not strict else 0
    typer.echo(
        f"benign-check: ok (block_ip outside known gaps 0, known gaps {n_known}, "
        f"proposals {len(run_result.proposals)} <= {limit})"
    )


@app.command("canary-reach")
def canary_reach_cmd(
    position: list[str] = typer.Option(
        [],
        "--position",
        help="Injection position (head / body_start / body_end); repeat it. Default: deception.html_injection_positions",
    ),
    limit_chars: int | None = typer.Option(
        None,
        "--limit-chars",
        help="Characters an agent tool reads (default: canary_reach.DEFAULT_LIMIT_CHARS)",
    ),
) -> None:
    """Where the injected AI canary lands in lab and synthetic pages, against a tool's read limit (#225, ADR-0010 S1).

    A canary past the characters a web tool reads is never seen. Exit 1 when a page expected to fit does not; known
    limits (a very large <head> without the head position) are reported only. No network, no database.
    """
    from tokiwa.eval import canary_reach

    report = canary_reach.check(
        positions=position or None,
        limit_chars=canary_reach.DEFAULT_LIMIT_CHARS if limit_chars is None else limit_chars,
    )
    typer.echo(canary_reach.render(report))
    if not report.ok:
        raise typer.Exit(1)


@app.command("nl-payload")
def nl_payload_cmd() -> None:
    """How often ai.natural_language_payload fires on technical texts of people and on explained payloads (#203).

    A report, no check: tests/aidetect/test_nl_payload_corpus.py holds the limits. The texts are made up, so the numbers
    are no estimate for a real site. No network, no database.
    """
    from tokiwa.eval import nl_corpus

    typer.echo(nl_corpus.render())


@app.command("multiseed")
def multiseed_cmd(
    profile: str = typer.Option(
        "ci", "--profile", "-p", help="Profile mix (name list, name=count, mixed, all, ci)"
    ),
    sessions: int | None = typer.Option(None, help="Sessions per named profile (as in `sim generate`)"),
    seeds: str = typer.Option("7,8,9", help="Seeds: 7,8,9 or 7-11 (inclusive) or both"),
    benign_ratio: float | None = typer.Option(
        None, help="Benign share of all sessions (as in `sim generate`)"
    ),
    spread: float = typer.Option(1800.0, help="Seconds over which session start times are spread"),
    jobs: int = typer.Option(1, help="Seeds replayed in parallel processes (each replay is CPU-bound)"),
    keep_datasets: bool = typer.Option(False, help="Keep each seed's generated dataset"),
    out: Path | None = typer.Option(None, "--out", "-o", help="Output dir (default eval/runs/seeds-<UTC>)"),
) -> None:
    """Same mix, several seeds: mean +- SD of the headline metrics (seeds.md / seeds.json) + one run per seed."""
    from tokiwa.eval.multiseed import parse_seeds, run_multiseed
    from tokiwa.eval.profiles import benign_extra_for_ratio, parse_mix

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    try:
        mix = parse_mix(profile, default_count=sessions)
        seed_list = parse_seeds(seeds)
        extra = benign_extra_for_ratio(mix, benign_ratio) if benign_ratio is not None else None
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    out_dir = out or default_runs_dir() / f"seeds-{utcnow().strftime('%Y%m%dT%H%M%SZ')}"
    asyncio.run(
        run_multiseed(
            mix,
            seed_list,
            out_dir,
            spread=spread,
            extra_benign=extra,
            benign_ratio=benign_ratio,
            jobs=jobs,
            keep_datasets=keep_datasets,
        )
    )
    typer.echo((out_dir / "seeds.md").read_text(encoding="utf-8"))


@app.command("sweep-ratio")
def sweep_ratio_cmd(
    ratio: list[float] = typer.Option(
        [], "--ratio", help="Benign share of all sessions (repeatable; default 0.5 0.9 0.95)"
    ),
    attack_mix: str | None = typer.Option(
        None,
        "--attack-mix",
        help="Attack profiles as name=count list (default: 38 sessions over the profile families)",
    ),
    seed: int = typer.Option(7, help="Random seed"),
    spread: float = typer.Option(1800.0, help="Seconds over which session start times are spread"),
    out: Path | None = typer.Option(None, "--out", "-o", help="Output dir (default eval/runs/ratio-<UTC>)"),
) -> None:
    """Precision / recall as the benign share of the sessions grows (same attack sessions in every point)."""
    from tokiwa.eval.profiles import parse_mix
    from tokiwa.eval.sweep import RATIO_ATTACK_MIX, parse_ratios, run_ratio_sweep

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    out_dir = out or default_runs_dir() / f"ratio-{utcnow().strftime('%Y%m%dT%H%M%SZ')}"
    try:
        ratios = parse_ratios([str(r) for r in ratio])
        mix = parse_mix(attack_mix) if attack_mix else dict(RATIO_ATTACK_MIX)
        asyncio.run(run_ratio_sweep(mix, ratios, seed=seed, out_dir=out_dir, spread=spread))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo((out_dir / "ratio-sweep.md").read_text(encoding="utf-8"))


@app.command("ablate")
def ablate_cmd(
    dataset: Path = typer.Option(
        ..., "--dataset", "-d", exists=True, dir_okay=False, help="Labelled JSONL dataset"
    ),
    variant: list[str] = typer.Option(
        [], "--variant", help="Variant to run besides the baseline (repeatable; default all)"
    ),
    list_variants: bool = typer.Option(False, "--list", help="Print the variants and exit"),
    jobs: int = typer.Option(1, help="Variants replayed in parallel processes"),
    out: Path | None = typer.Option(None, "--out", "-o", help="Output dir (default eval/runs/ablate-<UTC>)"),
) -> None:
    """Remove the UA / header features one at a time and report each one's contribution (#222)."""
    from tokiwa.eval.ablation import default_variants, run_ablation, select_variants

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    if list_variants:
        for name, v in default_variants().items():
            typer.echo(f"{name:38s} {v.description}")
        return
    try:
        chosen = select_variants(variant)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    out_dir = out or default_runs_dir() / f"ablate-{utcnow().strftime('%Y%m%dT%H%M%SZ')}"
    asyncio.run(run_ablation(dataset, out_dir, chosen, jobs=jobs))
    typer.echo((out_dir / "ablation.md").read_text(encoding="utf-8"))
