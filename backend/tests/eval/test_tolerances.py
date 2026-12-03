"""#127 / #174: CI tolerances per profile, the holdout headline in the report, the attack-only AUC."""

from __future__ import annotations

from typing import Any

import pytest

from tokiwa.eval.metrics import roc_auc
from tokiwa.eval.profiles import HOLDOUT_PROFILES, PROFILES, parse_mix
from tokiwa.eval.report import headline_rows
from tokiwa.eval.stats import rate_summary
from tokiwa.eval.sweep import default_params, parse_fixed, parse_value, point_knobs
from tokiwa.eval.tolerances import CI_MIX, MEASURED, TOLERANCES, Tolerance, check, derive


def _metrics(rows: dict[str, tuple[int, int, int]]) -> dict[str, Any]:
    return {
        "ai_attribution": {
            "per_profile": {p: {"predicted_ai": ai, "sessions": n} for p, (ai, _det, n) in rows.items()}
        },
        "per_profile": {p: {"detected_medium_plus": det, "sessions": n} for p, (_ai, det, n) in rows.items()},
    }


def test_ci_mix_has_30_sessions_per_ai_holdout_variant() -> None:
    ai_holdout = {p for p in HOLDOUT_PROFILES if PROFILES[p].actor == "ai_agent"}
    assert ai_holdout <= set(CI_MIX)
    assert all(CI_MIX[p] >= 30 for p in ai_holdout)
    assert parse_mix("ci") == CI_MIX


def test_every_ci_profile_has_a_measured_tolerance() -> None:
    assert set(MEASURED) == set(CI_MIX) == set(TOLERANCES)
    for profile, (ai, det, n) in MEASURED.items():
        assert n == CI_MIX[profile] and 0 <= ai <= n and 0 <= det <= n


def test_the_measured_run_passes_its_own_tolerances() -> None:
    assert check(_metrics(MEASURED)) == []


def test_floors_and_ceilings_catch_regressions() -> None:
    tol = derive({"llm_tool_chain": (12, 30, 30), "benign_browser": (0, 0, 30), "scanner": (0, 5, 5)})
    assert tol["llm_tool_chain"].ai_rate_min is not None and 0 < tol["llm_tool_chain"].ai_rate_min < 0.4
    assert tol["benign_browser"].ai_rate_max is not None and 0 < tol["benign_browser"].ai_rate_max < 0.2
    assert tol["scanner"].detection_min is not None
    bad = _metrics({"llm_tool_chain": (2, 30, 30), "benign_browser": (9, 9, 30), "scanner": (0, 5, 5)})
    problems = check(bad, tol)
    assert any(p.startswith("llm_tool_chain: AI attribution rate") for p in problems)
    assert any(p.startswith("benign_browser: AI attribution rate") for p in problems)
    assert any(p.startswith("benign_browser: medium+ detection rate") for p in problems)
    assert check(_metrics({}), {"x": Tolerance(ai_rate_min=0.1)}) == [
        "x: no sessions in this run (use --profile ci for the CI dataset)"
    ]


def test_report_leads_with_holdout_recall() -> None:
    m = {
        "by_generator": {
            "holdout": {
                "ai_recall": rate_summary(5, 30),
                "attack_detection_medium_plus": rate_summary(30, 30),
            },
            "scripted": {"ai_recall": rate_summary(10, 10)},
        }
    }
    rows = headline_rows(m)
    assert "holdout profiles (primary)" in rows[0] and "5 / 30" in rows[0]
    assert "scripted" in rows[2]
    assert "no sessions" in headline_rows({})[0]


def test_attack_only_auc_ignores_benign_sessions() -> None:
    # AI scores vs non-AI attackers only: easy benign negatives would lift it toward 1.
    assert roc_auc([0.9, 0.6], [0.7, 0.2]) == 0.75


def test_sweep_values_are_typed() -> None:
    assert parse_value("parallelism", "1") == 1 and parse_value("parallelism", "none") is None
    assert parse_value("browser_ua", "true") is True
    assert parse_value("think_median", "40") == 40.0
    assert parse_value("nl_vocab", "holdout") == "holdout"
    assert default_params("mutate", [], False) == {"mutate": [True, False]}
    assert len(default_params(None, [], True)) >= 9


def test_sweep_fixed_knobs_are_typed_and_validated() -> None:
    # --set knob=value: combined perturbations applied to every point of a sweep.
    assert parse_fixed(["browser_ua=true", "spec_rate=0", "parallelism=none"]) == {
        "browser_ua": True,
        "spec_rate": 0.0,
        "parallelism": None,
    }
    with pytest.raises(ValueError):
        parse_fixed(["browser_ua"])  # no "="
    with pytest.raises(ValueError):
        parse_fixed(["no_such_knob=1"])
    # the varied knob wins over --set, and the report does not list it again as a fixed knob
    knobs, others = point_knobs("mutate", True, {"mutate": False, "browser_ua": True})
    assert knobs == {"mutate": True, "browser_ua": True} and others == {"browser_ua": True}
