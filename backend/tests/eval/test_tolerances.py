"""#127 / #174: CI tolerances per profile, the holdout headline in the report, the attack-only AUC."""

from __future__ import annotations

from typing import Any

import pytest

from tokiwa.eval.metrics import roc_auc
from tokiwa.eval.profiles import HOLDOUT_PROFILES, PROFILES, parse_mix
from tokiwa.eval.report import headline_rows
from tokiwa.eval.stats import rate_summary
from tokiwa.eval.sweep import default_params, parse_fixed, parse_value, point_knobs
from tokiwa.eval.tolerances import (
    CAMPAIGN_FLOORS,
    CI_MIX,
    EVASION_PROFILES,
    MEASURED,
    MEASURED_CAMPAIGNS,
    TOLERANCES,
    Tolerance,
    check,
    check_campaigns,
    derive,
    derive_campaign_floors,
    measured_campaigns,
)


def _campaigns(rows: dict[str, tuple[int, int]]) -> dict[str, Any]:
    """The ``metrics["campaigns"]`` shape (only what the floors read)."""
    blocks = {k: {"detected_medium_plus": rate_summary(x, n)} for k, (x, n) in rows.items()}
    overall = blocks.pop("overall", None)
    return {"overall": overall, "by_profile": blocks}


def _metrics(
    rows: dict[str, tuple[int, int, int]], campaigns: dict[str, tuple[int, int]] | None = None
) -> dict[str, Any]:
    return {
        "ai_attribution": {
            "per_profile": {p: {"predicted_ai": ai, "sessions": n} for p, (ai, _det, n) in rows.items()}
        },
        "per_profile": {p: {"detected_medium_plus": det, "sessions": n} for p, (_ai, det, n) in rows.items()},
        "campaigns": _campaigns(MEASURED_CAMPAIGNS if campaigns is None else campaigns),
    }


def test_ci_mix_has_30_sessions_per_ai_holdout_variant() -> None:
    ai_holdout = {p for p in HOLDOUT_PROFILES if PROFILES[p].actor == "ai_agent"}
    assert ai_holdout <= set(CI_MIX)
    assert all(CI_MIX[p] >= (15 if p in EVASION_PROFILES else 30) for p in ai_holdout)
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
    assert check(_metrics({}), {"x": Tolerance(ai_rate_min=0.1)}, campaign_floors={}) == [
        "x: no sessions in this run (use --profile ci for the CI dataset)"
    ]


def test_campaign_floors_cover_every_ci_attacker_profile() -> None:
    attackers = {p for p, (_ai, _det, n) in MEASURED.items() if PROFILES[p].actor != "benign"}
    assert set(MEASURED_CAMPAIGNS) == attackers | {"overall"} == set(CAMPAIGN_FLOORS)
    for profile in attackers:
        # one campaign per attack session; the counts share the session attribution (MEASURED)
        assert MEASURED_CAMPAIGNS[profile][1] == CI_MIX[profile]
    assert MEASURED_CAMPAIGNS["overall"][1] == sum(CI_MIX[p] for p in attackers)
    assert MEASURED_CAMPAIGNS["overall"][0] == sum(MEASURED_CAMPAIGNS[p][0] for p in attackers)
    assert derive_campaign_floors(MEASURED_CAMPAIGNS) == CAMPAIGN_FLOORS
    assert all(0 < low < 1 for low in CAMPAIGN_FLOORS.values())


def test_the_overall_floor_is_a_tighter_miss_budget_than_the_profiles() -> None:
    """The overall floor allows ``budget`` misses; one miss in each of ``budget`` profiles passes every per-profile
    floor, one more miss fails the overall one."""
    x, n = MEASURED_CAMPAIGNS["overall"]
    floor = CAMPAIGN_FLOORS["overall"]
    budget = max(k for k in range(n) if (n - k) / n >= floor)
    profiles = sorted(p for p in MEASURED_CAMPAIGNS if p != "overall")
    assert len(profiles) > budget
    spread = dict(MEASURED_CAMPAIGNS)
    for profile in profiles[:budget]:
        px, pn = spread[profile]
        spread[profile] = (px - 1, pn)
    assert check_campaigns(_metrics({}, {**spread, "overall": (x - budget, n)})) == []
    px, pn = spread[profiles[budget]]
    over = {**spread, profiles[budget]: (px - 1, pn), "overall": (x - budget - 1, n)}
    assert check_campaigns(_metrics({}, over)) == [
        f"campaigns overall: medium+ detection rate {(x - budget - 1) / n:.3f} below the floor {floor:.3f} (n={n})"
    ]


def test_campaign_floor_violations_and_missing_blocks() -> None:
    collapsed = {k: (0, n) for k, (_x, n) in MEASURED_CAMPAIGNS.items()}
    problems = check_campaigns(_metrics({}, collapsed))
    assert len(problems) == len(CAMPAIGN_FLOORS)
    assert all("medium+ detection rate 0.000 below the floor" in p for p in problems)
    # a run without the campaign block (an older harness, or the time record broke the metric) fails CI
    no_block = _metrics(MEASURED)
    del no_block["campaigns"]
    assert check(no_block) == ["campaigns: no campaign metrics in this run (metrics.campaigns, #238)"]
    missing = {k: v for k, v in MEASURED_CAMPAIGNS.items() if k != "scanner"}
    assert check_campaigns(_metrics({}, missing)) == [
        "campaigns scanner: no campaigns in this run (use --profile ci for the CI dataset)"
    ]
    assert check_campaigns(_metrics({}, collapsed), {}) == []


def test_measured_campaigns_reads_the_run_back() -> None:
    assert measured_campaigns(_metrics({})) == MEASURED_CAMPAIGNS
    assert measured_campaigns({}) == {k: (0, 0) for k in MEASURED_CAMPAIGNS}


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
