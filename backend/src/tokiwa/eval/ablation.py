"""Ablation of the User-Agent / header features of the AI attribution (#222).

Question: how much of the AI attribution rests on what a client *says about itself* (User-Agent, HTTP headers) —
information an attacker controls — as opposed to how it behaves? Each variant replays the same dataset with one
feature removed; the difference to the baseline is that feature's contribution.

Features that depend on the UA or on headers (found by reading ``aidetect/fingerprints.py``, ``features.py``,
``scoring.py`` and the detectors; ``UA_HEADER_SIGNALS``):

====================  ====================================================================================
signal                source
====================  ====================================================================================
ai_declared_client    UA family ``ai_agent`` / ``ai_crawler`` from ``ua_catalog`` (+ per-tool strength)
llm_sdk_headers       ``x-stainless-*``, ``mcp-*``, ``anthropic-version``, ``openai-*`` request headers
automation_client     UA family http-library / cli-tool / headless / empty, ``nonstandard_mozilla_ua``,
                      ``empty_user_agent`` anomalies
browser_claim_mismatch  browser UA with a library header set, no Accept-Language, no client hints, no
                      Fetch Metadata (``fingerprints.header_anomalies``)
scanner_client        UA family ``scanner`` (counter-evidence for AI, evidence for the scanner / hostile head)
browser_consistent    UA family ``browser`` without mismatch, *plus* referer / static-asset ratios. Partly
                      behavioural: ablating it removes the "looks like a real browser" counter-evidence
multi_tool_source     number of distinct client fingerprints (UA family + stable header *names*) per source
                      IP: derived from UA / headers, indirectly
====================  ====================================================================================

Variants (``VARIANTS``): the baseline; each signal alone; all signals together; all signals plus the two detectors
that read the UA (``ai.llm_client_fingerprint``, ``web.scanner_ua``); and the *input-level* variant that strips the
User-Agent and the fingerprint headers from the replayed events (this also changes the sessionizer key, which the
signal ablations do not touch). The signal ablations force the signal to 0 inside
:func:`tokiwa.aidetect.scoring.signals` (``set_ablated_signals``) — everything else, including how sessions are
formed, is unchanged — so a single-signal difference is that signal's *marginal* contribution given all the others
(redundant evidence shows up as ~0; the "all" variant shows what remains without any of them).

Not ablated (read this before quoting a number): the sessionizer key (UA family + header names), Sigma rules that
match the UA, ``correlate/scoring`` actor inference, the triage evidence the LLM sees, and every behavioural signal.
The ``strip`` variant does remove the UA / fingerprint headers from all of them, but then also changes sessions.

Reading the table: per variant the AI recall (all AI sessions and the holdout profiles), the share of non-AI
sessions flagged AI, medium+ detection, ROC-AUC, and the **paired** change per session: how many sessions flipped
(AI sessions lost / gained, non-AI sessions newly or no longer flagged) with an exact two-sided sign test on the
discordant AI sessions. A flip count is more informative than comparing two intervals of the same sessions.

Everything here is the simulator's model of clients: UAs and headers of the profiles are written by us (``sim.py``),
so a contribution says "in this dataset", not "for real attackers". Real AI-attack-tool logs from victim sites are not
available (#222 part 2: not done, waiting for data).
"""

from __future__ import annotations

import asyncio
import json
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tokiwa.aidetect.scoring import known_signals
from tokiwa.eval.harness import ReplayOptions
from tokiwa.eval.report import run_evaluation
from tokiwa.eval.stats import binom_cdf

UA_HEADER_SIGNALS: tuple[str, ...] = (
    "ai_declared_client",
    "llm_sdk_headers",
    "automation_client",
    "browser_claim_mismatch",
    "scanner_client",
    "browser_consistent",
    "multi_tool_source",
)
UA_DETECTORS: tuple[str, ...] = ("ai.llm_client_fingerprint", "web.scanner_ua")


@dataclass(frozen=True)
class Variant:
    name: str
    description: str
    signals: tuple[str, ...] = ()
    disable_detectors: tuple[str, ...] = ()
    strip_ua_headers: bool = False
    tags: tuple[str, ...] = field(default=())

    def options(self) -> ReplayOptions:
        return ReplayOptions(
            llm="mock",
            detector_overrides=dict.fromkeys(self.disable_detectors, False),
            ablate_signals=self.signals,
            strip_ua_headers=self.strip_ua_headers,
        )


def default_variants() -> dict[str, Variant]:
    v = {"baseline": Variant("baseline", "nothing removed")}
    for sig in UA_HEADER_SIGNALS:
        v[f"no_{sig}"] = Variant(f"no_{sig}", f"signal {sig} forced to 0", signals=(sig,))
    v["no_ua_header_signals"] = Variant(
        "no_ua_header_signals", "all UA / header signals forced to 0", signals=UA_HEADER_SIGNALS
    )
    v["no_ua_header_signals_and_detectors"] = Variant(
        "no_ua_header_signals_and_detectors",
        "all UA / header signals to 0 and the UA-reading detectors disabled",
        signals=UA_HEADER_SIGNALS,
        disable_detectors=UA_DETECTORS,
    )
    v["strip_ua_headers"] = Variant(
        "strip_ua_headers",
        "User-Agent and fingerprint headers removed from the replayed events (input level; sessions change too)",
        strip_ua_headers=True,
    )
    return v


def select_variants(names: list[str]) -> dict[str, Variant]:
    allv = default_variants()
    if not names:
        return allv
    unknown = [n for n in names if n not in allv]
    if unknown:
        raise ValueError(f"unknown variant(s) {unknown}; choose from {sorted(allv)}")
    chosen = {"baseline": allv["baseline"]}  # always: every difference is against it
    chosen.update({n: allv[n] for n in names})
    return chosen


def check_signal_names() -> None:
    unknown = set(UA_HEADER_SIGNALS) - known_signals()
    if unknown:  # a renamed signal must not silently turn the ablation into a no-op
        raise RuntimeError(f"ablation lists signals that scoring.py no longer has: {sorted(unknown)}")


# ------------------------------------------------------------------------------------------------ measuring


def _rate(m: dict[str, Any], path: str) -> dict[str, Any]:
    return dict((m.get("intervals") or {}).get(path) or {})


def summarise(metrics: dict[str, Any]) -> dict[str, Any]:
    """The numbers one variant contributes to the table."""
    ai = metrics["ai_attribution"]
    holdout = (metrics.get("by_generator") or {}).get("holdout") or {}
    return {
        "ai_recall": _rate(metrics, "ai_attribution.recall"),
        "ai_recall_holdout": holdout.get("ai_recall") or {},
        "ai_fpr": _rate(metrics, "ai_attribution.fpr"),
        "ai_precision": _rate(metrics, "ai_attribution.precision"),
        "detection_medium_plus": _rate(metrics, "detection.attack_session_rate_medium_plus"),
        "benign_fpr_medium_plus": _rate(metrics, "detection.benign_session_fpr_medium_plus"),
        "auc": ai.get("auc"),
        "auc_attack_only": ai.get("auc_attack_only"),
        "alerts": metrics["alerts"]["total"],
        "ai_flag_rate_by_profile": {
            k: [v["predicted_ai"], v["sessions"]] for k, v in (ai.get("per_profile") or {}).items()
        },
        "ai_flagged_sessions": sorted(s["session"] for s in ai["sessions"] if s["predicted_ai"]),
        "ai_sessions": sorted(s["session"] for s in ai["sessions"] if s["actor"] == "ai_agent"),
        "notes": metrics["pipeline"].get("notes") or [],
    }


def sign_test_p(a: int, b: int) -> float | None:
    """Exact two-sided sign test on ``a`` vs ``b`` discordant pairs (None when there are none)."""
    n = a + b
    if n == 0:
        return None
    k = min(a, b)
    return round(min(1.0, 2.0 * binom_cdf(k, n, 0.5)), 4)


def paired_flips(base: dict[str, Any], var: dict[str, Any]) -> dict[str, Any]:
    """How many sessions changed their AI verdict between the baseline and a variant."""
    ai_truth = set(base["ai_sessions"])
    b, v = set(base["ai_flagged_sessions"]), set(var["ai_flagged_sessions"])
    lost_ai = len((b - v) & ai_truth)
    gained_ai = len((v - b) & ai_truth)
    return {
        "ai_sessions_lost": lost_ai,
        "ai_sessions_gained": gained_ai,
        "non_ai_newly_flagged": len((v - b) - ai_truth),
        "non_ai_no_longer_flagged": len((b - v) - ai_truth),
        "sign_test_p_ai": sign_test_p(lost_ai, gained_ai),
    }


def build_table(per_variant: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    base = per_variant["baseline"]
    rows = []
    for name, s in per_variant.items():
        row: dict[str, Any] = {"variant": name, **{k: s[k] for k in s if not k.endswith("sessions")}}
        row.pop("notes", None)
        row.pop("ai_flagged_sessions", None)
        if name != "baseline":
            row["flips"] = paired_flips(base, s)
            row["delta"] = {
                k: _delta(base, s, k)
                for k in ("ai_recall", "ai_recall_holdout", "ai_fpr", "detection_medium_plus")
            }
            row["delta"]["auc"] = _scalar_delta(base["auc"], s["auc"])
            row["delta"]["auc_attack_only"] = _scalar_delta(base["auc_attack_only"], s["auc_attack_only"])
        rows.append(row)
    return rows


def _delta(base: dict[str, Any], var: dict[str, Any], key: str) -> float | None:
    a, b = base[key].get("value"), var[key].get("value")
    return None if a is None or b is None else round(float(b) - float(a), 4)


def _scalar_delta(a: float | None, b: float | None) -> float | None:
    return None if a is None or b is None else round(float(b) - float(a), 4)


# ------------------------------------------------------------------------------------------------ running


def _fmt_rate(rs: dict[str, Any]) -> str:
    if not rs or not rs.get("n"):
        return "–"
    return f"{rs['value']:.3f} ({rs['x']}/{rs['n']})"


def _fmt_delta(v: float | None) -> str:
    return "–" if v is None else f"{v:+.3f}"


def render(doc: dict[str, Any]) -> str:
    rows = doc["table"]
    lines = [
        "# UA / header feature ablation",
        "",
        f"Dataset `{doc['dataset']}` ({doc['dataset_events']} events, {doc['dataset_sessions']} sessions, "
        f"{doc['ai_sessions']} AI sessions; seed {doc['dataset_seed']}), mock LLM, **1 seed**. "
        "Δ = variant − baseline. Read the signal differences as marginal contributions given all other signals; "
        "see `tokiwa/eval/ablation.py` for what is and is not ablated.",
        "",
        "| variant | AI recall (all) | Δ | AI recall (holdout) | Δ | non-AI flagged AI | Δ | medium+ detection | Δ "
        "| AUC (attack only) | Δ |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        d = r.get("delta") or {}
        auc = r["auc_attack_only"]
        lines.append(
            f"| {r['variant']} | {_fmt_rate(r['ai_recall'])} | {_fmt_delta(d.get('ai_recall'))} "
            f"| {_fmt_rate(r['ai_recall_holdout'])} | {_fmt_delta(d.get('ai_recall_holdout'))} "
            f"| {_fmt_rate(r['ai_fpr'])} | {_fmt_delta(d.get('ai_fpr'))} "
            f"| {_fmt_rate(r['detection_medium_plus'])} | {_fmt_delta(d.get('detection_medium_plus'))} "
            f"| {'–' if auc is None else f'{auc:.3f}'} | {_fmt_delta(d.get('auc_attack_only'))} |"
        )
    lines += [
        "",
        "Paired change per session (same sessions, baseline vs variant):",
        "",
        "| variant | AI sessions lost | AI sessions gained | non-AI newly flagged | non-AI no longer flagged "
        "| sign test p (AI) |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        f = r.get("flips")
        if not f:
            continue
        p = "–" if f["sign_test_p_ai"] is None else f"{f['sign_test_p_ai']:.4f}"
        lines.append(
            f"| {r['variant']} | {f['ai_sessions_lost']} | {f['ai_sessions_gained']} | {f['non_ai_newly_flagged']} "
            f"| {f['non_ai_no_longer_flagged']} | {p} |"
        )
    profiles = sorted({p for r in rows for p in r["ai_flag_rate_by_profile"]})
    if profiles:
        lines += ["", "AI-flagged / sessions per profile:", "", "| variant | " + " | ".join(profiles) + " |"]
        lines.append("|---|" + "---|" * len(profiles))
        for r in rows:
            cells = [
                "–"
                if p not in r["ai_flag_rate_by_profile"]
                else "{}/{}".format(*r["ai_flag_rate_by_profile"][p])
                for p in profiles
            ]
            lines.append(f"| {r['variant']} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "Not done: validation on logs of real AI attack tools from victim sites (no data; #222 part 2).",
        "",
    ]
    return "\n".join(lines)


async def _run_variant(job: dict[str, Any]) -> dict[str, Any]:
    variant = default_variants()[job["name"]]
    doc = await run_evaluation(
        Path(job["dataset"]), Path(job["out"]) / f"run-{variant.name}", variant.options()
    )
    return {"name": variant.name, "metrics": summarise(doc["metrics"]), "dataset": doc["dataset"]}


def _worker(job: dict[str, Any]) -> dict[str, Any]:
    return asyncio.run(_run_variant(job))


async def run_ablation(
    dataset: Path, out_dir: Path, variants: dict[str, Variant] | None = None, *, jobs: int = 1
) -> dict[str, Any]:
    """Replay ``dataset`` once per variant, write ``ablation.json`` / ``ablation.md``, return the document."""
    check_signal_names()
    variants = variants or default_variants()
    await asyncio.to_thread(out_dir.mkdir, parents=True, exist_ok=True)
    work = [{"name": n, "dataset": str(dataset), "out": str(out_dir)} for n in variants]
    results: list[dict[str, Any]]
    if jobs > 1 and len(work) > 1:
        loop = asyncio.get_running_loop()
        with ProcessPoolExecutor(max_workers=jobs, mp_context=multiprocessing.get_context("spawn")) as pool:
            results = list(await asyncio.gather(*(loop.run_in_executor(pool, _worker, w) for w in work)))
    else:
        results = [await _run_variant(w) for w in work]
    per_variant = {r["name"]: r["metrics"] for r in results}
    meta_file = dataset.with_name(dataset.name.removesuffix(".jsonl") + ".meta.json")
    seed = None
    if meta_file.is_file():
        seed = json.loads(meta_file.read_text(encoding="utf-8")).get("seed")
    ds = results[0]["dataset"]
    doc = {
        "dataset": str(dataset),
        "dataset_events": ds["events"],
        "dataset_sessions": ds["sessions"],
        "dataset_seed": seed,
        "ai_sessions": len(per_variant["baseline"]["ai_sessions"]),
        "variants": {n: v.description for n, v in variants.items()},
        "table": build_table(per_variant),
    }
    (out_dir / "ablation.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "ablation.md").write_text(render(doc), encoding="utf-8")
    return doc
