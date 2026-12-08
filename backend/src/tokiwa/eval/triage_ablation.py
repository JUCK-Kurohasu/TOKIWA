"""Triage ablation (#239 (3) and (4)): how much does the triage verdict add to the behavioural AI score?

The session AI score the evaluation uses is ``combined = max(behaviour, alert, triage)`` (``metrics.py``): the
sessionizer's ``actor_session.ai_score`` (behaviour), the alert's ``ai_score``, and the triage record's
``ai_agent_likelihood``. This module recomputes the AI attribution after the fact (no second replay) with the triage
term replaced:

========================  ==================================================================================
``behaviour_only``        behaviour score alone (what an AI-attribution without alerts or triage would say)
``behaviour_alert``       max(behaviour, alert score) — no triage at all
``triage_actual``         what the run produced (``combined``)
``triage_all_benign``     triage fixed to 0 ("everything is benign"). Because ``combined`` is a max, this equals
                          ``behaviour_alert`` — the control that shows a verdict that always says "no" adds nothing
``triage_all_malicious``  triage fixed to 1 ("everything is AI") on every session that was triaged in the run.
                          The control for the other side: the attribution then only says "was this session
                          alerted", so its precision is what a triage that always answers yes would score
========================  ==================================================================================

The fixed variants touch the same sessions the real triage touched (sessions with a triaged alert or incident), so
the differences are comparable. This is a **metric substitution on one replay**, not a re-run with a different
triage: the replay's triage results do not feed back into ``actor_session.ai_score`` or into the alert's
``ai_score`` (triage writes only its own record), which is why the substitution is exact for the scores read here.
Correlation / incident severity can depend on triage in the pipeline; those effects are not modelled.

``paired_auc`` is the triage-alone AUC against the behaviour AUC **on the same sessions** (those that have a triage
result). The existing ``ai_attribution.auc_by_source.triage`` is over a different population (triage exists only on
alerted sessions), so comparing it to the other sources overstates or understates the difference. The delta gets a
bootstrap interval (sessions resampled, fixed seed).

With ``--llm mock`` all of this describes the rule fallback (triage copies the alert score), not an LLM; the block
carries ``measures_llm`` so the report can say so. Use ``--llm live`` (docs/wiki/Lab-and-Evaluation) for the real thing.
"""

from __future__ import annotations

import random
from typing import Any

from tokiwa.eval.dataset import Truth
from tokiwa.eval.harness import RunResults
from tokiwa.eval.metrics import _Attribution, _session_scores, _triage_result, binary_scores, ratio, roc_auc
from tokiwa.eval.stats import auc_rank, rate_summary

VARIANTS = (
    "behaviour_only",
    "behaviour_alert",
    "triage_actual",
    "triage_all_benign",
    "triage_all_malicious",
)
BOOTSTRAP_RESAMPLES = 500
BOOTSTRAP_SEED = 20261208
MIN_PER_CLASS_FOR_CI = 5


def _score(variant: str, sc: dict[str, Any]) -> float:
    behaviour = float(sc["behaviour"] or 0.0)
    alert = float(sc["alert"] or 0.0)
    triage = sc["triage"]
    if variant == "behaviour_only":
        return behaviour
    base = max(behaviour, alert)
    if variant == "behaviour_alert":
        return base
    if variant == "triage_actual":
        return float(sc["combined"])
    if variant == "triage_all_benign":
        return base if triage is not None else float(sc["combined"])
    if variant == "triage_all_malicious":
        return 1.0 if triage is not None else float(sc["combined"])
    raise ValueError(variant)


def _variant_summary(rows: list[tuple[bool, bool, float, bool]], threshold: float) -> dict[str, Any]:
    """rows: (is_ai, is_attack, score, sessionizer says ai_agent)."""
    tp = fp = fn = tn = 0
    pos: list[float] = []
    neg: list[float] = []
    atk_neg: list[float] = []
    for is_ai, is_attack, score, cls_ai in rows:
        predicted = score >= threshold or cls_ai
        if is_ai:
            tp, fn = tp + int(predicted), fn + int(not predicted)
            pos.append(score)
        else:
            fp, tn = fp + int(predicted), tn + int(not predicted)
            neg.append(score)
            if is_attack:
                atk_neg.append(score)
    out = binary_scores(tp, fp, fn, tn)
    out["precision_ci"] = rate_summary(tp, tp + fp)
    out["recall_ci"] = rate_summary(tp, tp + fn)
    out["fpr"] = ratio(fp, fp + tn)
    out["auc"] = roc_auc(pos, neg)
    out["auc_attack_only"] = roc_auc(pos, atk_neg)
    return out


def _verdict_agreement(truth: Truth, att: _Attribution) -> dict[str, Any]:
    """Malicious-verdict agreement of the real triage and of the two constant verdicts, over triaged items with truth."""
    items: list[tuple[dict[str, Any], set[str]]] = []
    for a in att.res.alerts:
        result = _triage_result(a.get("triage"))
        if result is not None:
            items.append((result, att.alert_sessions.get(a["id"], set())))
    for i in att.res.incidents:
        result = _triage_result(i.get("triage"))
        if result is not None:
            items.append((result, att.sessions_for_ips(i.get("source_ips") or [])))
    judged = actual_ok = benign_ok = malicious_ok = 0
    for result, names in items:
        actor = att.truth_actor(names)
        if actor is None:
            continue
        judged += 1
        is_attack = actor != "benign"
        malicious = result.get("actor_type") != "benign" and float(result.get("confidence") or 0.0) >= 0.5
        actual_ok += int(malicious == is_attack)
        benign_ok += int(not is_attack)
        malicious_ok += int(is_attack)
    return {
        "judged_against_truth": judged,
        "actual": rate_summary(actual_ok, judged),
        "all_benign": rate_summary(benign_ok, judged),
        "all_malicious": rate_summary(malicious_ok, judged),
    }


def _paired_auc(sessions: list[dict[str, Any]]) -> dict[str, Any]:
    """Triage-alone vs behaviour vs alert AUC on the sessions that have a triage result."""
    subset = [s for s in sessions if s["triage"] is not None]
    pos = [s for s in subset if s["is_ai"]]
    neg = [s for s in subset if not s["is_ai"]]

    def auc(key: str, items_pos: list[dict[str, Any]], items_neg: list[dict[str, Any]]) -> float | None:
        return auc_rank([float(s[key] or 0.0) for s in items_pos], [float(s[key] or 0.0) for s in items_neg])

    out: dict[str, Any] = {
        "sessions_with_triage": len(subset),
        "ai_sessions": len(pos),
        "non_ai_sessions": len(neg),
        "triage": None,
        "behaviour": None,
        "alert": None,
        "delta_triage_minus_behaviour": None,
        "delta_ci_low": None,
        "delta_ci_high": None,
        "bootstrap": f"{BOOTSTRAP_RESAMPLES} resamples of sessions, seed {BOOTSTRAP_SEED}, 95 % percentile interval",
    }
    t, b, a = auc("triage", pos, neg), auc("behaviour", pos, neg), auc("alert", pos, neg)
    if t is None or b is None:
        return out
    out.update(
        triage=round(t, 4),
        behaviour=round(b, 4),
        alert=None if a is None else round(a, 4),
        delta_triage_minus_behaviour=round(t - b, 4),
    )
    if len(pos) < MIN_PER_CLASS_FOR_CI or len(neg) < MIN_PER_CLASS_FOR_CI:
        return out
    rng = random.Random(BOOTSTRAP_SEED)
    deltas: list[float] = []
    for _ in range(BOOTSTRAP_RESAMPLES):
        bp = [pos[rng.randrange(len(pos))] for _ in pos]
        bn = [neg[rng.randrange(len(neg))] for _ in neg]
        bt, bb = auc("triage", bp, bn), auc("behaviour", bp, bn)
        if bt is not None and bb is not None:
            deltas.append(bt - bb)
    if deltas:
        deltas.sort()
        out["delta_ci_low"] = round(deltas[int(0.025 * (len(deltas) - 1))], 4)
        out["delta_ci_high"] = round(deltas[int(0.975 * (len(deltas) - 1))], 4)
    return out


def triage_ablation(truth: Truth, att: _Attribution, res: RunResults, threshold: float) -> dict[str, Any]:
    sessions: list[dict[str, Any]] = []
    for st in sorted(truth.sessions.values(), key=lambda s: s.session):
        sc = _session_scores(st, att)
        sessions.append(
            {
                "is_ai": st.is_ai,
                "is_attack": st.is_attack,
                "cls_ai": "ai_agent" in sc["classifications"],
                **{k: sc[k] for k in ("behaviour", "alert", "triage", "combined")},
            }
        )
    variants = {
        v: _variant_summary(
            [(s["is_ai"], s["is_attack"], _score(v, s), s["cls_ai"]) for s in sessions], threshold
        )
        for v in VARIANTS
    }
    mock = res.llm_provider == "mock"
    return {
        "threshold": threshold,
        "measures_llm": not mock,
        "caveat": (
            "provider=mock: the 'triage' is the rule fallback (it copies the alert ai_score); the differences below "
            "describe that fallback, not an LLM"
            if mock
            else None
        ),
        "sessions_with_triage": sum(1 for s in sessions if s["triage"] is not None),
        "variants": variants,
        "verdict_agreement": _verdict_agreement(truth, att),
        "paired_auc": _paired_auc(sessions),
        "note": (
            "metric substitution on one replay (no re-run); triage_all_benign == behaviour_alert because the "
            "session score is a max"
        ),
    }
