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

A second sweep varies the benign share instead (#238 (4)): ``tokiwa eval sweep-ratio`` keeps the attack sessions fixed,
adds benign sessions until they are 50 % / 90 % / 95 % ... of all sessions and reports precision and recall per point
(:func:`run_ratio_sweep`).

    tokiwa eval sweep-ratio --ratio 0.5 --ratio 0.9 --ratio 0.95 --seed 7

Not part of the per-push CI (a full sweep takes tens of minutes); the CI job checks the holdout profiles instead.
"""

from __future__ import annotations

import asyncio
import json
import math
from dataclasses import fields
from pathlib import Path
from typing import Any

from tokiwa.eval.dataset import write_dataset
from tokiwa.eval.harness import ReplayOptions
from tokiwa.eval.profiles import KNOB_SWEEPS, AgentKnobs, benign_extra_for_ratio, get_profile
from tokiwa.eval.report import run_evaluation
from tokiwa.eval.sim import build_plans, exchanges_to_events, simulate_offline
from tokiwa.eval.stats import clopper_pearson, rate_summary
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


# ----------------------------------------------------------------------------------- benign-ratio sweep (#238 (4))

# Small attack set (one of each profile family, 38 sessions) so that high benign shares stay affordable: at 0.95 it
# already means ~700 benign sessions. Use --attack-mix for the CI mix when 200 attack sessions are worth the replay time.
RATIO_ATTACK_MIX: dict[str, int] = {
    "ai_agent": 4,
    "api_only_agent": 4,
    "headless_browser_agent": 4,
    "llm_tool_chain": 4,
    "mcp_fetch_agent": 4,
    "slow_rotating_agent": 4,
    "ua_rotating_agent": 4,
    "scanner": 4,
    "human_attacker": 4,
    "llm_app_attacker": 2,
}
DEFAULT_RATIOS = (0.5, 0.9, 0.95)
EXTRAPOLATE_TO = (0.99, 0.999, 0.9999)


def precision_at(tpr: float, fpr: float, benign_share: float) -> float | None:
    """Precision of a detector with the given per-session rates when ``benign_share`` of the sessions are benign."""
    tp = tpr * (1.0 - benign_share)
    fp = fpr * benign_share
    return tp / (tp + fp) if tp + fp > 0 else None


def _round(v: float | None) -> float | None:
    return None if v is None else round(v, 4)


def ratio_point(doc: dict[str, Any], ratio: float) -> dict[str, Any]:
    """One row of the ratio sweep from a run's metrics document."""
    m = doc["metrics"]
    det = m["detection"]
    a, b = det["attack_sessions"], det["benign_sessions"]
    tp, fp = det["attack_sessions_detected_medium_plus"], det["benign_sessions_alerted_medium_plus"]
    recall_lo = clopper_pearson(tp, a)
    fpr_hi = clopper_pearson(fp, b)
    pessimistic = None
    if recall_lo and fpr_hi:
        pessimistic = precision_at(recall_lo[0], fpr_hi[1], b / (a + b))
    return {
        "target_ratio": ratio,
        "attack_sessions": a,
        "benign_sessions": b,
        "benign_share": round(b / (a + b), 4) if a + b else None,
        "recall_medium_plus": rate_summary(tp, a),
        "benign_fpr_medium_plus": rate_summary(fp, b),
        "session_precision_medium_plus": rate_summary(tp, tp + fp),
        "session_precision_lower_bound": _round(pessimistic),
        "alert_precision": m["intervals"]["alerts.precision"],
        "alerts": m["alerts"]["total"],
        "ai_precision": m["intervals"]["ai_attribution.precision"],
        "ai_recall": m["intervals"]["ai_attribution.recall"],
        "ai_fpr": m["intervals"]["ai_attribution.fpr"],
        "false_positive_detectors": {r["rule_id"]: r["fp"] for r in m["per_detector"] if r["fp"]},
        "events": doc["dataset"]["events"],
    }


def extrapolate(points: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Precision at benign shares beyond what was replayed, from the largest point's per-session rates.

    Assumes recall and the false-positive rate do not change with the benign share (sessions are scored one by one;
    this is the usual base-rate argument, not a measurement). The pessimistic column uses the lower end of the recall
    interval and the upper end of the FPR interval together, so it is not a joint 95 % bound. With 0 false positives
    in ``n`` benign sessions the FPR upper bound is about ``3 / n``: this column, not the point precision of 1.0, is
    what the data can support at high prevalence.
    """
    if not points:
        return []
    big = max(points, key=lambda p: p["benign_sessions"])
    r, f = big["recall_medium_plus"], big["benign_fpr_medium_plus"]
    if not r["n"] or not f["n"]:
        return []
    out = []
    for share in EXTRAPOLATE_TO:
        out.append(
            {
                "benign_share": share,
                "from_benign_sessions": big["benign_sessions"],
                "precision_point": _round(precision_at(float(r["value"]), float(f["value"]), share)),
                "precision_pessimistic": _round(precision_at(float(r["ci_low"]), float(f["ci_high"]), share)),
            }
        )
    return out


async def run_ratio_sweep(
    attack_mix: dict[str, int],
    ratios: list[float],
    *,
    seed: int = 7,
    out_dir: Path,
    spread: float = 1800.0,
) -> dict[str, Any]:
    """Replay the same attack sessions with more and more benign sessions around them.

    All sessions are simulated once for the largest ratio; every point uses all attack sessions and the first ``B``
    benign sessions of that list, so the points differ only in how many benign sessions there are (the attack
    sessions are bit-identical). Benign sessions beyond the mix use addresses spread over 100.64.0.0/10
    (``tokiwa.eval.sim.BENIGN_EXTRA_POOL``). Each point is a full replay with the mock LLM.
    """
    if any(get_profile(n).actor == "benign" for n in attack_mix):
        raise ValueError(
            "--attack-mix must contain attack profiles only (benign sessions are added by the ratio)"
        )
    ratios = sorted(set(ratios))
    await asyncio.to_thread(out_dir.mkdir, parents=True, exist_ok=True)
    extra = benign_extra_for_ratio(attack_mix, ratios[-1])
    plans = build_plans(dict(attack_mix), seed=seed, spread_seconds=spread, extra_benign=extra)
    exchanges = await simulate_offline(plans, lab=VirtualLab(canary=True))
    attack_names = {p.session for p in plans if get_profile(p.profile).actor != "benign"}
    benign_order = [p.session for p in plans if get_profile(p.profile).actor == "benign"]
    attacks = sum(attack_mix.values())
    rows = []
    for ratio in ratios:
        want = min(len(benign_order), math.ceil(round(attacks * ratio / (1.0 - ratio), 9)))
        keep = attack_names | set(benign_order[:want])
        subset = [e for e in exchanges if e.labels["session"] in keep]
        ds = out_dir / f"ratio-{ratio:g}.jsonl"
        write_dataset(
            ds,
            exchanges_to_events(subset, seed=seed),
            {"mode": "ratio-sweep", "seed": seed, "attack_mix": attack_mix, "benign_ratio": ratio},
        )
        doc = await run_evaluation(ds, out_dir / f"run-ratio-{ratio:g}", ReplayOptions(llm="mock"))
        rows.append(ratio_point(doc, ratio))
        ds.unlink(missing_ok=True)
        ds.with_name(ds.name.removesuffix(".jsonl") + ".meta.json").unlink(missing_ok=True)
    result = {"seed": seed, "attack_mix": attack_mix, "points": rows, "extrapolation": extrapolate(rows)}
    (out_dir / "ratio-sweep.json").write_text(
        json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8"
    )
    (out_dir / "ratio-sweep.md").write_text(render_ratio(result), encoding="utf-8")
    return result


def _fmt_p(v: float | None) -> str:
    return "–" if v is None else f"{v:.3f}"


def render_ratio(result: dict[str, Any]) -> str:
    rows = result["points"]
    lines = [
        "# Precision / recall vs benign share",
        "",
        f"Seed {result['seed']} (one seed: repeat with other seeds to see the spread), mock LLM, attack sessions "
        f"identical in every row (mix: {result['attack_mix']}). Benign sessions are added up to the target share. "
        "Session-level: an attack session is *detected* when a medium+ alert is attributed to it; a benign session "
        "with one is a false positive. 95 % Clopper–Pearson intervals; fewer than 30 trials = reference value.",
        "",
        "| benign share | attack / benign sessions | recall (medium+) | benign FPR (medium+) "
        "| session precision (medium+) | precision, pessimistic | alert precision | AI precision | AI recall "
        "| false positives by detector |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for p in rows:
        fp = ", ".join(f"{k}:{v}" for k, v in p["false_positive_detectors"].items()) or "–"
        lines.append(
            f"| {p['benign_share']:.3f} (target {p['target_ratio']:g}) "
            f"| {p['attack_sessions']} / {p['benign_sessions']} "
            f"| {_rate(p['recall_medium_plus'])} | {_rate(p['benign_fpr_medium_plus'])} "
            f"| {_rate(p['session_precision_medium_plus'])} | {_fmt_p(p['session_precision_lower_bound'])} "
            f"| {_rate(p['alert_precision'])} | {_rate(p['ai_precision'])} | {_rate(p['ai_recall'])} | {fp} |"
        )
    lines += [
        "",
        "*precision, pessimistic*: recall at the lower end and FPR at the upper end of their 95 % intervals together "
        "(not a joint 95 % bound). With 0 false positives the point precision is 1.0 at any share; this column is "
        "what the numbers can support at that share (it is limited by the number of attack sessions as much as by "
        "the benign ones; the extrapolation below is where the benign count matters).",
        "",
    ]
    ex = result.get("extrapolation") or []
    if ex:
        lines += [
            f"Extrapolation from the largest point ({ex[0]['from_benign_sessions']} benign sessions), assuming recall "
            "and FPR stay as measured when the benign share grows (a calculation, not a measurement):",
            "",
            "| benign share | precision (point) | precision (pessimistic) |",
            "|---|---|---|",
        ]
        lines += [
            f"| {e['benign_share']:g} | {_fmt_p(e['precision_point'])} | {_fmt_p(e['precision_pessimistic'])} |"
            for e in ex
        ]
        lines.append("")
    return "\n".join(lines)


def parse_ratios(values: list[str]) -> list[float]:
    out = [float(v) for v in values] if values else list(DEFAULT_RATIOS)
    for r in out:
        if not 0.0 < r < 1.0:
            raise ValueError(f"ratio must be between 0 and 1 (exclusive), got {r}")
    return out
