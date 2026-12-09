"""Triage ablation (#239 (3), (4)): metric substitution and the paired triage-vs-behaviour AUC, on synthetic results."""

from __future__ import annotations

from typing import Any

from tokiwa.eval.dataset import SessionTruth, Truth
from tokiwa.eval.harness import RunResults
from tokiwa.eval.metrics import _Attribution
from tokiwa.eval.stats import auc_rank, mean_sd
from tokiwa.eval.triage_ablation import triage_ablation

THRESHOLD = 0.7

# session -> (actor, behaviour score, alert score or None for "no alert", triage likelihood or None)
SCENARIO: dict[str, tuple[str, float, float | None, float | None]] = {
    "ai1": ("ai_agent", 0.2, 0.5, 0.9),  # triage lifts it over the threshold
    "ai2": ("ai_agent", 0.1, 0.3, 0.4),
    "hum1": ("human", 0.1, 0.2, 0.3),
    "hum2": ("human", 0.3, 0.6, 0.8),  # a wrong triage verdict: a human judged AI
    "ben": ("benign", 0.0, None, None),  # never alerted, so never triaged
}


def _results(provider: str = "mock") -> tuple[Truth, RunResults]:
    sessions = {
        n: SessionTruth(session=n, actor=a, profile=n, event_ids=[f"e-{n}"])
        for n, (a, *_rest) in SCENARIO.items()
    }
    by_event = {
        f"e-{n}": {"session": n, "actor": a, "attack": "none" if a == "benign" else "sqli"}
        for n, (a, *_r) in SCENARIO.items()
    }
    res = RunResults(llm_provider=provider)
    for n, (_actor, behaviour, alert, triage) in SCENARIO.items():
        res.events.append({"id": f"e-{n}", "session_id": f"p-{n}", "source_ip": None})
        res.sessions.append(
            {"id": f"p-{n}", "ai_score": behaviour, "classification": "unknown", "request_count": 9}
        )
        if alert is None:
            continue
        record: dict[str, Any] | None = None
        if triage is not None:
            record = {
                "tier": "fast",
                "result": {
                    "ai_agent_likelihood": triage,
                    "actor_type": "ai_agent" if triage >= 0.5 else "human",
                    "confidence": 0.8,
                },
            }
        res.alerts.append(
            {
                "id": f"a-{n}",
                "evidence_event_ids": [f"e-{n}"],
                "source_ip": None,
                "severity": "medium",
                "ai_score": alert,
                "triage": record,
                "incident_id": None,
            }
        )
    return Truth(by_event=by_event, sessions=sessions), res


def test_fixed_triage_variants_are_a_substitution_of_the_triage_term() -> None:
    truth, res = _results()
    out = triage_ablation(truth, _Attribution(truth, res), res, THRESHOLD)
    v = out["variants"]
    # without triage nobody is over the 0.7 threshold; the real triage flags ai1 (right) and hum2 (wrong)
    assert (v["behaviour_only"]["tp"], v["behaviour_only"]["fp"]) == (0, 0)
    assert (v["behaviour_alert"]["tp"], v["behaviour_alert"]["fp"]) == (0, 0)
    assert (v["triage_actual"]["tp"], v["triage_actual"]["fp"], v["triage_actual"]["fn"]) == (1, 1, 1)
    # a max() makes "triage says 0 for everything" identical to "no triage"
    assert v["triage_all_benign"] == v["behaviour_alert"]
    # "triage says 1 for everything" flags every session that was triaged, and only those (ben was not)
    assert (v["triage_all_malicious"]["tp"], v["triage_all_malicious"]["fp"]) == (2, 2)
    assert v["triage_all_malicious"]["tn"] == 1
    assert out["sessions_with_triage"] == 4 and out["measures_llm"] is False and out["caveat"]


def test_paired_auc_compares_triage_and_behaviour_on_the_same_sessions() -> None:
    truth, res = _results()
    p = triage_ablation(truth, _Attribution(truth, res), res, THRESHOLD)["paired_auc"]
    assert (p["sessions_with_triage"], p["ai_sessions"], p["non_ai_sessions"]) == (4, 2, 2)
    assert p["triage"] == 0.75  # (0.9, 0.4) vs (0.3, 0.8): three of four pairs ordered right
    assert p["behaviour"] == 0.375  # (0.2, 0.1) vs (0.1, 0.3)
    assert p["delta_triage_minus_behaviour"] == 0.375
    assert p["delta_ci_low"] is None  # 2 sessions per class: too few for an interval


def test_verdict_agreement_of_constant_verdicts_is_the_attack_share() -> None:
    truth, res = _results()
    va = triage_ablation(truth, _Attribution(truth, res), res, THRESHOLD)["verdict_agreement"]
    assert va["judged_against_truth"] == 4  # four triaged alerts, all on attack sessions
    assert va["all_malicious"]["value"] == 1.0 and va["all_benign"]["value"] == 0.0


def test_rank_auc_matches_the_pairwise_definition_with_ties() -> None:
    from tokiwa.eval.metrics import roc_auc

    pos, neg = [0.9, 0.5, 0.5, 0.2], [0.5, 0.1, 0.9, 0.3, 0.3]
    assert abs((auc_rank(pos, neg) or 0) - (roc_auc(pos, neg) or 0)) < 1e-3
    assert auc_rank([], neg) is None


def test_mean_sd_uses_the_sample_standard_deviation() -> None:
    out = mean_sd([1.0, 2.0, 3.0])
    assert out["mean"] == 2.0 and out["sd"] == 1.0 and out["n"] == 3
    assert mean_sd([5.0])["sd"] is None
