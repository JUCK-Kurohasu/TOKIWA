"""Sensitivity sweep of the AI-agent detection (#174 (2)): vary one behaviour of the ``ai_agent`` script at a time.

The scripted ``ai_agent`` profile acts out every hypothesis the detectors were written against, so its recall is
near 1 whatever changes. A sweep turns one hypothesis off at a time (:class:`tokiwa.eval.profiles.AgentKnobs`):
serial instead of parallel calls, longer pauses, a browser UA, no OpenAPI fetch, no / foreign natural language, no
canary following, no mutation. For each value it generates ``sessions`` AI sessions (plus benign and non-AI attack
sessions as negatives), replays them through the pipeline with the mock LLM and reports AI recall with its 95 %
interval, medium+ detection and the attack-only AUC. Use >= 30 AI sessions per point (#174 (5)).

    tokiwa eval sweep --param parallelism                 # the default values in KNOB_SWEEPS
    tokiwa eval sweep --param think_median --value 5 --value 60 --sessions 30
    tokiwa eval sweep --all --sessions 30 --out eval/runs/sweep-2026-12

Not part of the per-push CI (a full sweep takes tens of minutes); the CI job checks the holdout profiles instead.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import fields
from pathlib import Path
from typing import Any

from tokiwa.eval.dataset import write_dataset
from tokiwa.eval.harness import ReplayOptions
from tokiwa.eval.profiles import KNOB_SWEEPS, AgentKnobs
from tokiwa.eval.report import run_evaluation
from tokiwa.eval.sim import build_plans, exchanges_to_events, simulate_offline
from tokiwa.eval.stats import rate_summary
from tokiwa.eval.virtual import VirtualLab

NEGATIVES: dict[str, int] = {"benign_browser": 20, "scanner": 5, "human_attacker": 5}


def parse_value(param: str, raw: str) -> object:
    """CLI text -> the knob's type (``none`` for an optional number, ``true`` / ``false`` for flags)."""
    names = {f.name: f for f in fields(AgentKnobs)}
    if param not in names:
        raise ValueError(f"unknown knob {param!r}; choose from {', '.join(sorted(names))}")
    default = getattr(AgentKnobs(), param)
    text = raw.strip().lower()
    if isinstance(default, bool):
        if text not in ("true", "false", "1", "0", "yes", "no"):
            raise ValueError(f"{param} takes true / false, not {raw!r}")
        return text in ("true", "1", "yes")
    if text in ("none", "default", ""):
        return None
    if param == "nl_vocab":
        if text not in ("scripted", "holdout"):
            raise ValueError("nl_vocab takes scripted / holdout")
        return text
    if param == "parallelism":
        return int(text)
    return float(text)


def parse_fixed(items: list[str]) -> dict[str, object]:
    """``["browser_ua=true", "spec_rate=0"]`` -> knobs applied to every point (combined perturbations)."""
    out: dict[str, object] = {}
    for item in items:
        name, sep, raw = item.partition("=")
        if not sep:
            raise ValueError(f"--set takes knob=value, not {item!r}")
        out[name.strip()] = parse_value(name.strip(), raw)
    return out


def point_knobs(
    param: str, value: object, fixed: dict[str, object] | None
) -> tuple[dict[str, object], dict[str, object]]:
    """(knobs the point is generated with, the other fixed knobs to report). The varied knob wins over ``--set``."""
    others = {k: v for k, v in (fixed or {}).items() if k != param}
    return {**others, param: value}, others


async def _dataset(knobs: dict[str, object], *, sessions: int, seed: int, path: Path) -> None:
    mix = {"ai_agent": sessions, **NEGATIVES}
    plans = build_plans(mix, seed=seed)
    for plan in plans:
        if plan.profile == "ai_agent":
            plan.knobs = dict(knobs)
    exchanges = await simulate_offline(plans, lab=VirtualLab(canary=True))
    write_dataset(
        path,
        exchanges_to_events(exchanges, seed=seed),
        {"mode": "sweep", "seed": seed, "mix": mix, "knobs": knobs},
    )


async def sweep_point(
    param: str,
    value: object,
    *,
    sessions: int,
    seed: int,
    out_dir: Path,
    fixed: dict[str, object] | None = None,
) -> dict[str, Any]:
    knobs, others = point_knobs(param, value, fixed)
    name = ",".join(f"{k}={v}" for k, v in sorted(knobs.items()))
    ds = out_dir / f"{name}.jsonl"
    await _dataset(knobs, sessions=sessions, seed=seed, path=ds)
    doc = await run_evaluation(ds, out_dir / f"run-{name}", ReplayOptions(llm="mock"))
    m = doc["metrics"]
    ai = m["ai_attribution"]["per_profile"].get("ai_agent", {})
    det = m["per_profile"].get("ai_agent", {})
    neg_ai = sum(v["predicted_ai"] for k, v in m["ai_attribution"]["per_profile"].items() if k in NEGATIVES)
    neg_n = sum(v["sessions"] for k, v in m["ai_attribution"]["per_profile"].items() if k in NEGATIVES)
    return {
        "param": param,
        "value": value,
        "fixed": others,
        "default": value == getattr(AgentKnobs(), param) and not others,
        "ai_recall": rate_summary(int(ai.get("predicted_ai") or 0), int(ai.get("sessions") or 0)),
        "detection_medium_plus": rate_summary(
            int(det.get("detected_medium_plus") or 0), int(det.get("sessions") or 0)
        ),
        "non_ai_flagged_ai": rate_summary(neg_ai, neg_n),
        "auc_attack_only": m["ai_attribution"].get("auc_attack_only"),
    }


def _write_outputs(rows: list[dict[str, Any]], *, sessions: int, seed: int, out_dir: Path) -> None:
    (out_dir / "sweep.json").write_text(json.dumps(rows, indent=2, default=str) + "\n", encoding="utf-8")
    (out_dir / "sweep.md").write_text(render(rows, sessions=sessions, seed=seed), encoding="utf-8")


async def run_sweep(
    params: dict[str, list[object]],
    *,
    sessions: int = 30,
    seed: int = 7,
    out_dir: Path,
    fixed: dict[str, object] | None = None,
) -> list[dict[str, Any]]:
    await asyncio.to_thread(out_dir.mkdir, parents=True, exist_ok=True)
    rows = []
    for param, values in params.items():
        for value in values:
            rows.append(
                await sweep_point(param, value, sessions=sessions, seed=seed, out_dir=out_dir, fixed=fixed)
            )
    await asyncio.to_thread(_write_outputs, rows, sessions=sessions, seed=seed, out_dir=out_dir)
    return rows


def _rate(rs: dict[str, Any]) -> str:
    if not rs.get("n"):
        return "–"
    ci = f" [{rs['ci_low']:.2f}–{rs['ci_high']:.2f}]" if rs.get("ci_low") is not None else ""
    return f"{rs['value']:.2f} ({rs['x']}/{rs['n']}){ci}"


def render(rows: list[dict[str, Any]], *, sessions: int, seed: int) -> str:
    lines = [
        "# AI-agent sensitivity sweep",
        "",
        f"{sessions} ai_agent sessions per point (seed {seed}, mock LLM); negatives: "
        + ", ".join(f"{k} {v}" for k, v in NEGATIVES.items())
        + ". One knob changed at a time (plus the fixed knobs shown in the row, if any); the row marked * is the"
        + " scripted default. 95 % Clopper–Pearson intervals.",
        "",
        "| knob | value | AI recall | medium+ detection | non-AI judged AI | attack-only AUC |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        auc = r["auc_attack_only"]
        fixed = r.get("fixed") or {}
        extra = f" (+ {', '.join(f'{k}={v}' for k, v in fixed.items())})" if fixed else ""
        lines.append(
            f"| {r['param']} | {r['value']}{' *' if r['default'] else ''}{extra} | {_rate(r['ai_recall'])} | "
            f"{_rate(r['detection_medium_plus'])} | {_rate(r['non_ai_flagged_ai'])} | "
            f"{'–' if auc is None else f'{auc:.3f}'} |"
        )
    return "\n".join(lines) + "\n"


def default_params(param: str | None, values: list[str], all_knobs: bool) -> dict[str, list[object]]:
    if all_knobs:
        return {k: list(v) for k, v in KNOB_SWEEPS.items()}
    if param is None:
        raise ValueError("give --param <knob> or --all")
    if values:
        return {param: [parse_value(param, v) for v in values]}
    if param not in KNOB_SWEEPS:
        parse_value(param, "none")  # raises the "unknown knob" error
    return {param: list(KNOB_SWEEPS[param])}
