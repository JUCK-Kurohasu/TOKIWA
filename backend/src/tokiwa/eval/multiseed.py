"""Several seeds, one table: mean ± SD of the headline metrics (#238).

One seed is one draw of the simulator: a rate measured on it carries sampling noise from the dataset itself (which
sessions were drawn), not only the binomial uncertainty of the 95 % interval. ``tokiwa eval multiseed`` generates one
dataset per seed (same profiles / counts / ratio), replays each through the pipeline in turn and aggregates:

* **mean ± SD** of each per-seed value (sample SD, ``n - 1``; shown with the number of seeds — with fewer than two
  seeds there is no SD), plus the min / max seed;
* for rates, the **pooled** count over all seeds (x / n summed) with its 95 % Clopper–Pearson interval. Pooling is
  fair because the seeds are independent datasets; it treats every session as one trial.

Output: ``seeds.json`` / ``seeds.md`` in the output directory, and ``seed-<s>/run`` per seed (the usual
``metrics.json`` / ``report.md``, so a single seed can still be read — and compared — on its own). A normal
``tokiwa eval run`` of one dataset is unchanged. Each seed's dataset is deleted after its replay (``--keep-datasets``
keeps them). ``--jobs`` runs seeds in separate processes (the replay resets process-wide singletons, so seeds are
never run concurrently inside one process).
"""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import shutil
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from tokiwa.eval.dataset import generate_events, write_dataset
from tokiwa.eval.harness import ReplayOptions
from tokiwa.eval.report import run_evaluation
from tokiwa.eval.stats import mean_sd, rate_summary

# (label, location in metrics.json, kind). A "rate" location holds {x, n, ...}; a "scalar" one a number or None.
# Dotted paths walk nested dicts; ``intervals.<path>`` is a single key that itself contains dots.
Spec = tuple[str, tuple[str, ...], str]
HEADLINE: tuple[Spec, ...] = (
    (
        "attack session detection, medium+ (primary)",
        ("intervals", "detection.attack_session_rate_medium_plus"),
        "rate",
    ),
    ("benign session FPR, medium+", ("intervals", "detection.benign_session_fpr_medium_plus"), "rate"),
    ("alert precision", ("intervals", "alerts.precision"), "rate"),
    ("AI recall, holdout profiles (primary)", ("by_generator", "holdout", "ai_recall"), "rate"),
    (
        "attack detection medium+, holdout profiles",
        ("by_generator", "holdout", "attack_detection_medium_plus"),
        "rate",
    ),
    ("AI recall, scripted profiles", ("by_generator", "scripted", "ai_recall"), "rate"),
    ("AI attribution precision (all)", ("intervals", "ai_attribution.precision"), "rate"),
    ("AI attribution recall (all)", ("intervals", "ai_attribution.recall"), "rate"),
    ("AI attribution FPR (non-AI flagged AI)", ("intervals", "ai_attribution.fpr"), "rate"),
    ("AI ROC-AUC (all sessions)", ("ai_attribution", "auc"), "scalar"),
    ("AI ROC-AUC, attack sessions only", ("ai_attribution", "auc_attack_only"), "scalar"),
    ("campaigns detected (medium+)", ("campaigns", "overall", "detected_medium_plus"), "rate"),
    (
        "time to first medium+ alert, median s",
        ("campaigns", "overall", "time_to_first_medium_s", "median"),
        "scalar",
    ),
    (
        "time to first medium+ alert, p90 s",
        ("campaigns", "overall", "time_to_first_medium_s", "p90"),
        "scalar",
    ),
    ("time to incident, median s", ("campaigns", "overall", "time_to_incident_s", "median"), "scalar"),
    (
        "triage − behaviour AUC (paired)",
        ("triage_ablation", "paired_auc", "delta_triage_minus_behaviour"),
        "scalar",
    ),
)


def _dig(metrics: dict[str, Any], path: Sequence[str]) -> Any:
    cur: Any = metrics
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def aggregate(per_seed: dict[int, dict[str, Any]], specs: Sequence[Spec] = HEADLINE) -> list[dict[str, Any]]:
    """``{seed: metrics}`` -> one row per metric: per-seed values, mean ± SD, and the pooled rate when it is one."""
    rows: list[dict[str, Any]] = []
    for label, path, kind in specs:
        values: dict[int, float] = {}
        xs = ns = 0
        for seed, metrics in sorted(per_seed.items()):
            got = _dig(metrics, path)
            if kind == "rate":
                if isinstance(got, dict) and got.get("n"):
                    values[seed] = float(got["x"]) / float(got["n"])
                    xs += int(got["x"])
                    ns += int(got["n"])
            elif isinstance(got, int | float):
                values[seed] = float(got)
        row: dict[str, Any] = {
            "metric": label,
            "path": ".".join(path),
            "kind": kind,
            "per_seed": {str(k): round(v, 4) for k, v in values.items()},
            "seeds_with_value": len(values),
            **mean_sd(list(values.values())),
        }
        if kind == "rate":
            row["pooled"] = rate_summary(xs, ns)
        rows.append(row)
    return rows


def _fmt(v: object, digits: int = 3) -> str:
    return "–" if v is None else f"{float(v):.{digits}f}"  # type: ignore[arg-type]


def render(rows: list[dict[str, Any]], *, seeds: list[int], meta: dict[str, Any]) -> str:
    lines = [
        "# Multi-seed evaluation",
        "",
        f"**{len(seeds)} seed(s)**: {', '.join(str(s) for s in seeds)}. Mix: `{meta.get('mix')}`"
        + (f", benign ratio {meta['benign_ratio']}" if meta.get("benign_ratio") else "")
        + f", LLM provider: {meta.get('llm', 'mock')}.",
        "",
        "mean ± SD is over the per-seed values (sample SD, n−1; no SD with a single seed). `pooled` sums the counts of "
        "all seeds (x / n) and gives the 95 % Clopper–Pearson interval of the pooled rate. A seed is one draw of the "
        "simulator, so the SD shows how much the number moves with the draw; the interval shows how much the "
        "session count limits it. Not an estimate of real-world performance (the simulator's profiles are models).",
        "",
        "| metric | mean ± SD | min – max | seeds | pooled x / n (95% CI) |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        if r["mean"] is None:
            lines.append(f"| {r['metric']} | – | – | 0 | – |")
            continue
        sd = "n/a" if r["sd"] is None else f"{r['sd']:.3f}"
        pooled = ""
        if r["kind"] == "rate":
            p = r["pooled"]
            pooled = f"{p['x']} / {p['n']} ({_fmt(p['ci_low'])} – {_fmt(p['ci_high'])})"
        lines.append(
            f"| {r['metric']} | {r['mean']:.3f} ± {sd} | {_fmt(r['min'])} – {_fmt(r['max'])} "
            f"| {r['seeds_with_value']} / {len(seeds)} | {pooled} |"
        )
    lines += ["", "Per-seed values:", "", "| metric | " + " | ".join(f"seed {s}" for s in seeds) + " |"]
    lines.append("|---|" + "---|" * len(seeds))
    for r in rows:
        cells = [_fmt(r["per_seed"].get(str(s))) for s in seeds]
        lines.append(f"| {r['metric']} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


async def _one_seed(job: dict[str, Any]) -> dict[str, Any]:
    seed = int(job["seed"])
    root = Path(job["out"]) / f"seed-{seed}"
    root.mkdir(parents=True, exist_ok=True)
    ds = root / "dataset.jsonl"
    events = await generate_events(
        job["mix"], seed=seed, spread_seconds=job["spread"], extra_benign=job.get("extra_benign") or None
    )
    write_dataset(ds, events, {"mode": "multiseed", "seed": seed, "mix": job["mix"]})
    opts = ReplayOptions(llm="mock")
    doc = await run_evaluation(ds, root / "run", opts)
    if not job.get("keep_datasets"):
        ds.unlink(missing_ok=True)
        ds.with_name("dataset.meta.json").unlink(missing_ok=True)
    return {"seed": seed, "metrics": doc["metrics"], "dataset": doc["dataset"]}


def _worker(job: dict[str, Any]) -> dict[str, Any]:
    return asyncio.run(_one_seed(job))


async def run_multiseed(
    mix: dict[str, int],
    seeds: list[int],
    out_dir: Path,
    *,
    spread: float = 1800.0,
    extra_benign: dict[str, int] | None = None,
    benign_ratio: float | None = None,
    jobs: int = 1,
    keep_datasets: bool = False,
) -> dict[str, Any]:
    """Run every seed, aggregate, write ``seeds.json`` / ``seeds.md``. Returns the document."""
    if not seeds or len(set(seeds)) != len(seeds):
        raise ValueError("give at least one seed, each once")
    await asyncio.to_thread(out_dir.mkdir, parents=True, exist_ok=True)
    work = [
        {
            "seed": s,
            "mix": mix,
            "spread": spread,
            "extra_benign": extra_benign,
            "out": str(out_dir),
            "keep_datasets": keep_datasets,
        }
        for s in seeds
    ]
    results: list[dict[str, Any]] = []
    if jobs > 1 and len(seeds) > 1:
        loop = asyncio.get_running_loop()
        with ProcessPoolExecutor(max_workers=jobs, mp_context=multiprocessing.get_context("spawn")) as pool:
            results = list(await asyncio.gather(*(loop.run_in_executor(pool, _worker, w) for w in work)))
    else:
        for w in work:
            results.append(await _one_seed(w))
    per_seed = {int(r["seed"]): r["metrics"] for r in results}
    rows = aggregate(per_seed)
    meta = {"mix": mix, "benign_ratio": benign_ratio, "extra_benign": extra_benign, "llm": "mock"}
    doc = {
        "seeds": sorted(per_seed),
        "n_seeds": len(per_seed),
        "meta": meta,
        "sessions_per_seed": {str(r["seed"]): r["dataset"].get("sessions") for r in results},
        "metrics": rows,
    }
    (out_dir / "seeds.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "seeds.md").write_text(render(rows, seeds=sorted(per_seed), meta=meta), encoding="utf-8")
    if not keep_datasets:
        for s in per_seed:
            shutil.rmtree(out_dir / f"seed-{s}" / "run" / "work", ignore_errors=True)
    return doc


def parse_seeds(text: str) -> list[int]:
    """``"7,8,9"`` or ``"7-11"`` (inclusive range) or a mix of both."""
    out: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        lo, sep, hi = part.partition("-")
        if sep and lo and hi:
            out.extend(range(int(lo), int(hi) + 1))
        else:
            out.append(int(part))
    if not out:
        raise ValueError("no seeds given")
    return out
