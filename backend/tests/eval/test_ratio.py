"""Benign-ratio datasets, the ratio sweep's arithmetic and --max-sessions sampling (#238 (4), #239 (3))."""

from __future__ import annotations

import ipaddress
from collections import Counter

import pytest

from tokiwa.eval.dataset import generate_events, sample_sessions
from tokiwa.eval.profiles import NAT_EXIT_IP, benign_extra_for_ratio, parse_mix
from tokiwa.eval.sim import BENIGN_EXTRA_POOL, build_plans
from tokiwa.eval.sweep import extrapolate, parse_ratios, precision_at, ratio_point
from tokiwa.eval.tolerances import CI_SEED


def test_ratio_arithmetic() -> None:
    mix = {"ai_agent": 3, "scanner": 2, "human_attacker": 5}
    assert benign_extra_for_ratio(mix, 0.5) == {"benign_browser": 10}
    assert benign_extra_for_ratio(mix, 0.99) == {
        "benign_browser": 990
    }  # 10 attacks: no float residue (989 + 1)
    # benign sessions already in the mix count and are topped up in proportion
    both = {**mix, "benign_browser": 6, "nat_browsers": 2}
    extra = benign_extra_for_ratio(both, 0.9)  # 90 benign in total
    assert sum(extra.values()) + 8 == 90 and extra["benign_browser"] > extra["nat_browsers"]
    with pytest.raises(ValueError):
        benign_extra_for_ratio(mix, 1.0)
    with pytest.raises(ValueError):
        benign_extra_for_ratio({"benign_browser": 5}, 0.5)  # no attack session to be a ratio of
    with pytest.raises(ValueError):
        benign_extra_for_ratio({"scanner": 1, "benign_browser": 50}, 0.5)  # already more benign than that


def test_extra_benign_leaves_the_base_sessions_untouched_and_uses_its_own_addresses() -> None:
    mix = parse_mix("ci")
    base = build_plans(mix, seed=CI_SEED)
    more = build_plans(mix, seed=CI_SEED, extra_benign={"benign_browser": 600})
    assert more[: len(base)] == base  # same seed: the CI dataset does not change when the option is off or on
    extras = more[len(base) :]
    assert len(extras) == 600 and {p.profile for p in extras} == {"benign_browser"}
    ips = [p.identity.source_ip for p in extras]
    assert len(set(ips)) == 600 and NAT_EXIT_IP not in ips
    assert all(ipaddress.ip_address(i) in BENIGN_EXTRA_POOL for i in ips)
    assert len({ipaddress.ip_network(f"{i}/24", strict=False) for i in ips}) > 590  # spread over /24 prefixes
    taken = {p.identity.source_ip for p in base}
    assert not taken & set(ips)
    names = [p.session for p in more]
    assert len(set(names)) == len(names) and extras[0].session == "benign_browser-31"  # numbering continues
    with pytest.raises(ValueError):
        build_plans({"scanner": 1}, seed=1, extra_benign={"scanner": 1})  # extras are benign profiles only


async def test_a_dataset_with_hundreds_of_benign_sessions_can_be_generated() -> None:
    events = await generate_events({"ai_agent": 2}, seed=3, extra_benign={"benign_browser": 520})
    actors = {e.labels["session"]: e.labels["actor"] for e in events}
    assert Counter(actors.values()) == {"benign": 520, "ai_agent": 2}


async def test_sampling_is_stratified_deterministic_and_keeps_whole_sessions() -> None:
    events = await generate_events(
        {"ai_agent": 4, "scanner": 4, "benign_browser": 10, "human_attacker": 2}, seed=2
    )
    kept, info = sample_sessions(events, 6, seed=1)
    again, _ = sample_sessions(events, 6, seed=1)
    assert [e.id for e in kept] == [e.id for e in again]
    profiles = {e.labels["profile"] for e in kept}
    assert profiles == {"ai_agent", "scanner", "benign_browser", "human_attacker"}  # every profile survives
    names = {e.labels["session"] for e in kept}
    assert len(names) == info["sessions_after"] == 6 and info["sessions_before"] == 20
    full = Counter(e.labels["session"] for e in events)
    assert all(Counter(e.labels["session"] for e in kept)[n] == full[n] for n in names)  # no half sessions
    assert sample_sessions(events, 0)[0] == events and sample_sessions(events, 99)[0] == events


def test_precision_bound_moves_with_the_number_of_benign_sessions_even_with_zero_false_positives() -> None:
    def doc(benign: int) -> dict:
        return {
            "metrics": {
                "detection": {
                    "attack_sessions": 40,
                    "benign_sessions": benign,
                    "attack_sessions_detected_medium_plus": 40,
                    "benign_sessions_alerted_medium_plus": 0,
                },
                "intervals": {
                    "alerts.precision": {"x": 1, "n": 1},
                    "ai_attribution.precision": {"x": 1, "n": 1},
                    "ai_attribution.recall": {"x": 1, "n": 1},
                    "ai_attribution.fpr": {"x": 0, "n": benign},
                },
                "alerts": {"total": 1},
                "per_detector": [],
            },
            "dataset": {"events": 1},
        }

    small, large = ratio_point(doc(50), 0.55), ratio_point(doc(500), 0.93)
    assert (
        small["session_precision_medium_plus"]["value"]
        == large["session_precision_medium_plus"]["value"]
        == 1.0
    )
    assert small["session_precision_lower_bound"] < 1.0 and large["session_precision_lower_bound"] < 1.0
    # more benign sessions tested -> a tighter FPR bound -> a higher pessimistic precision once the share is extrapolated
    assert extrapolate([large])[0]["precision_pessimistic"] > extrapolate([small])[0]["precision_pessimistic"]
    ex = extrapolate([small, large])
    assert ex[0]["from_benign_sessions"] == 500 and ex[0]["precision_point"] == 1.0
    assert ex[0]["precision_pessimistic"] > ex[-1]["precision_pessimistic"]  # worse at higher prevalence
    assert precision_at(1.0, 0.01, 0.99) == pytest.approx(0.01 / (0.01 + 0.0099))
    assert parse_ratios([]) == [0.5, 0.9, 0.95]
    with pytest.raises(ValueError):
        parse_ratios(["1"])
