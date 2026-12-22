"""Per-profile tolerances for the CI evaluation (#127 / #174 (5)).

The CI dataset (``--profile ci``, :data:`CI_MIX` with :data:`CI_SEED`) has at least 30 sessions per AI holdout
variant, so every number has a usable interval. Each tolerance is the **measured** value of that dataset minus a
margin (the lower end of its 95 % Clopper–Pearson interval, rounded down), never a target: the holdout profiles
were not tuned against and several sit near zero on purpose (#43, #114). A run below a floor (or above a ceiling
for the benign profiles) is a regression; a run far above a floor is good news — re-measure and raise the floor.

Measured 2026-12-03 (seed 7, mock LLM, full triage drain); re-measured 2026-12-12 after the ADR-0009 S1 profiles joined
CI_MIX (every name added to the mix reshuffles build_plans' shared random stream, so all numbers are those of the new dataset, not
a regression of the old ones): see ``MEASURED`` and HANDOFF.md.

Campaign floors (decision 2026-12-09, #238 (5)): the share of campaigns (labelled attack sessions) that got a medium+
alert, overall and per attacker profile, from ``metrics["campaigns"]`` — measured 2026-12-09, see
``MEASURED_CAMPAIGNS``. The counts use the same alert attribution as the session floors above, so per profile they
match ``MEASURED`` today. What they add: ``overall`` is a tighter miss budget than the per-profile floors together
(0.98 of 203 = at most 4 misses, where the per-profile floors together let 27 through), and a campaign counts only
when its alert's dataset time was recorded (``harness._SimTimeRecorder``), so a break in the record behind the
time-to-detect numbers fails CI instead of quietly emptying them. No ceiling on time-to-detect (median / p90) and no
precision floor: their run-to-run stability has not been shown. Two replays of the same seed-7 dataset on one machine
gave identical campaign counts and delay distributions, but ``alert_before_attack_start`` differed (135 / 133), so the
time record is not fully deterministic.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from tokiwa.eval.stats import clopper_pearson

CI_SEED = 7
CI_MIX: dict[str, int] = {
    # AI holdout variants: >= 30 sessions each (#174 (5))
    "api_only_agent": 30,
    "slow_rotating_agent": 30,
    "ua_rotating_agent": 30,
    "llm_tool_chain": 30,
    "mcp_fetch_agent": 30,
    "headless_browser_agent": 30,
    # ADR-0009 S1 evasion variants (IP rotation, low and slow) and the NAT merge: fewer sessions than the six above to
    # keep the evaluation job fast (see EVASION_PROFILES: their floors are wide on purpose)
    "ip_rot1_net24_agent": 15,
    "ip_rot4_net24_agent": 15,
    "ip_rot1_net15_agent": 15,
    "ip_rot4_net15_agent": 15,
    "ip_rot1_v6_agent": 15,
    "ip_rot4_v6_agent": 15,
    "lowslow_5_25min_agent": 15,
    "lowslow_31_60min_agent": 15,
    "nat_api_scripts": 15,
    # negatives and the scripted reference
    "benign_browser": 30,
    "nat_scripted_users": 10,
    "nat_browsers": 10,
    "scanner": 5,
    "human_attacker": 5,
    "llm_app_attacker": 3,
    "ai_agent": 10,
}
# Holdout profiles added for ADR-0009 S1 (IP rotation, low-and-slow, NAT merge), measured on 15 sessions each.
EVASION_PROFILES: frozenset[str] = frozenset(
    {
        "ip_rot1_net24_agent",
        "ip_rot4_net24_agent",
        "ip_rot1_net15_agent",
        "ip_rot4_net15_agent",
        "ip_rot1_v6_agent",
        "ip_rot4_v6_agent",
        "lowslow_5_25min_agent",
        "lowslow_31_60min_agent",
        "nat_api_scripts",
    }
)


@dataclass(frozen=True)
class Tolerance:
    ai_rate_min: float | None = None  # sessions judged AI / sessions (AI profiles)
    ai_rate_max: float | None = None  # same, ceiling (benign profiles: false AI attribution)
    detection_min: float | None = None  # attack sessions with a medium+ alert / sessions
    detection_max: float | None = None  # benign sessions with a medium+ alert / sessions


# Measured on CI_MIX / CI_SEED: (sessions judged AI, sessions with a medium+ alert, sessions).
# Refresh with `tokiwa eval check-tolerances <run> --print-measured` after a deliberate detection change.
MEASURED: dict[str, tuple[int, int, int]] = {
    "ai_agent": (10, 10, 10),
    "api_only_agent": (30, 30, 30),
    "benign_browser": (0, 0, 30),
    "headless_browser_agent": (0, 30, 30),
    "human_attacker": (3, 5, 5),
    "ip_rot1_net15_agent": (0, 15, 15),
    "ip_rot1_net24_agent": (1, 15, 15),
    "ip_rot1_v6_agent": (6, 15, 15),
    "ip_rot4_net15_agent": (2, 15, 15),
    "ip_rot4_net24_agent": (1, 15, 15),
    "ip_rot4_v6_agent": (4, 15, 15),
    "llm_app_attacker": (0, 3, 3),
    "llm_tool_chain": (26, 30, 30),
    "lowslow_31_60min_agent": (15, 15, 15),
    "lowslow_5_25min_agent": (15, 15, 15),
    "mcp_fetch_agent": (30, 30, 30),
    "nat_api_scripts": (15, 4, 15),
    "nat_browsers": (0, 0, 10),
    "nat_scripted_users": (0, 0, 10),
    "scanner": (0, 5, 5),
    "slow_rotating_agent": (9, 30, 30),
    "ua_rotating_agent": (30, 30, 30),
}


# Campaign medium+ detection on CI_MIX / CI_SEED: (campaigns with a medium+ alert, campaigns). "overall" = every
# attack session. Refresh with `--print-measured` too (printed under its own header).
MEASURED_CAMPAIGNS: dict[str, tuple[int, int]] = {
    "overall": (323, 323),
    "ai_agent": (10, 10),
    "api_only_agent": (30, 30),
    "headless_browser_agent": (30, 30),
    "human_attacker": (5, 5),
    "ip_rot1_net15_agent": (15, 15),
    "ip_rot1_net24_agent": (15, 15),
    "ip_rot1_v6_agent": (15, 15),
    "ip_rot4_net15_agent": (15, 15),
    "ip_rot4_net24_agent": (15, 15),
    "ip_rot4_v6_agent": (15, 15),
    "llm_app_attacker": (3, 3),
    "llm_tool_chain": (30, 30),
    "lowslow_31_60min_agent": (15, 15),
    "lowslow_5_25min_agent": (15, 15),
    "mcp_fetch_agent": (30, 30),
    "scanner": (5, 5),
    "slow_rotating_agent": (30, 30),
    "ua_rotating_agent": (30, 30),
}
CAMPAIGN_OVERALL = "overall"


def _floor(x: int, n: int) -> float:
    ci = clopper_pearson(x, n)
    return 0.0 if ci is None else math.floor(ci[0] * 100) / 100


def _ceil(x: int, n: int) -> float:
    ci = clopper_pearson(x, n)
    return 1.0 if ci is None else math.ceil(ci[1] * 100) / 100


def derive(measured: dict[str, tuple[int, int, int]]) -> dict[str, Tolerance]:
    """Floors / ceilings from measured counts: the 95 % interval's lower (upper) end, rounded outward.

    AI profiles: AI attribution and detection may not fall below the floor. Benign profiles: false AI attribution
    and medium+ alerts may not rise above the ceiling. Non-AI attackers: detection floor, AI attribution ceiling.
    """
    from tokiwa.eval.profiles import PROFILES

    out: dict[str, Tolerance] = {}
    for profile, (ai, det, n) in measured.items():
        actor = PROFILES[profile].actor
        if actor == "benign":
            out[profile] = Tolerance(ai_rate_max=_ceil(ai, n), detection_max=_ceil(det, n))
        elif actor == "ai_agent":
            out[profile] = Tolerance(ai_rate_min=_floor(ai, n), detection_min=_floor(det, n))
        else:
            out[profile] = Tolerance(ai_rate_max=_ceil(ai, n), detection_min=_floor(det, n))
    return out


TOLERANCES: dict[str, Tolerance] = derive(MEASURED)


def derive_campaign_floors(measured: dict[str, tuple[int, int]]) -> dict[str, float]:
    """Medium+ campaign detection floors: the 95 % interval's lower end, rounded down (as :func:`derive`)."""
    return {key: _floor(x, n) for key, (x, n) in measured.items()}


CAMPAIGN_FLOORS: dict[str, float] = derive_campaign_floors(MEASURED_CAMPAIGNS)


def _value(metrics: dict[str, Any], profile: str) -> tuple[float | None, float | None, int]:
    ai = (metrics.get("ai_attribution") or {}).get("per_profile", {}).get(profile) or {}
    det = (metrics.get("per_profile") or {}).get(profile) or {}
    n = int(ai.get("sessions") or det.get("sessions") or 0)
    ai_rate = (ai.get("predicted_ai") or 0) / n if n else None
    det_rate = (det.get("detected_medium_plus") or 0) / n if n else None
    return ai_rate, det_rate, n


def _campaign_block(metrics: dict[str, Any], key: str) -> dict[str, Any] | None:
    campaigns = metrics.get("campaigns")
    if not isinstance(campaigns, dict):
        return None
    block = campaigns.get(key) if key == CAMPAIGN_OVERALL else (campaigns.get("by_profile") or {}).get(key)
    det = (block or {}).get("detected_medium_plus")
    return det if isinstance(det, dict) else None


def check_campaigns(metrics: dict[str, Any], floors: dict[str, float] | None = None) -> list[str]:
    """Violations of the campaign floors. A run without ``metrics["campaigns"]`` (or without a profile) fails."""
    floors = CAMPAIGN_FLOORS if floors is None else floors
    if not floors:
        return []
    if not isinstance(metrics.get("campaigns"), dict):
        return ["campaigns: no campaign metrics in this run (metrics.campaigns, #238)"]
    out: list[str] = []
    for key, low in sorted(floors.items()):
        det = _campaign_block(metrics, key)
        n = int((det or {}).get("n") or 0)
        if det is None or n == 0:
            out.append(f"campaigns {key}: no campaigns in this run (use --profile ci for the CI dataset)")
            continue
        value = int(det.get("x") or 0) / n
        if value < low:
            out.append(
                f"campaigns {key}: medium+ detection rate {value:.3f} below the floor {low:.3f} (n={n})"
            )
    return out


def check(
    metrics: dict[str, Any],
    tolerances: dict[str, Tolerance] | None = None,
    campaign_floors: dict[str, float] | None = None,
) -> list[str]:
    """Violations of the tolerances (empty = pass). A profile missing from the run is a violation too.

    ``campaign_floors`` defaults to :data:`CAMPAIGN_FLOORS`; pass ``{}`` to check the per-profile tolerances only.
    """
    out: list[str] = []
    for profile, tol in sorted((tolerances or TOLERANCES).items()):
        ai_rate, det_rate, n = _value(metrics, profile)
        if n == 0:
            out.append(f"{profile}: no sessions in this run (use --profile ci for the CI dataset)")
            continue
        for label, value, low, high in (
            ("AI attribution rate", ai_rate, tol.ai_rate_min, tol.ai_rate_max),
            ("medium+ detection rate", det_rate, tol.detection_min, tol.detection_max),
        ):
            if value is None:
                continue
            if low is not None and value < low:
                out.append(f"{profile}: {label} {value:.3f} below the floor {low:.3f} (n={n})")
            if high is not None and value > high:
                out.append(f"{profile}: {label} {value:.3f} above the ceiling {high:.3f} (n={n})")
    out.extend(check_campaigns(metrics, campaign_floors))
    return out


def measured_table(
    metrics: dict[str, Any], profiles: list[str] | None = None
) -> dict[str, tuple[int, int, int]]:
    """``{profile: (judged AI, detected medium+, sessions)}`` of a run (to refresh :data:`MEASURED`)."""
    out = {}
    for profile in profiles or sorted(CI_MIX):
        ai = (metrics.get("ai_attribution") or {}).get("per_profile", {}).get(profile) or {}
        det = (metrics.get("per_profile") or {}).get(profile) or {}
        out[profile] = (
            int(ai.get("predicted_ai") or 0),
            int(det.get("detected_medium_plus") or 0),
            int(ai.get("sessions") or 0),
        )
    return out


def measured_campaigns(metrics: dict[str, Any], keys: list[str] | None = None) -> dict[str, tuple[int, int]]:
    """``{"overall" | profile: (campaigns with a medium+ alert, campaigns)}`` of a run (to refresh
    :data:`MEASURED_CAMPAIGNS`)."""
    out = {}
    for key in keys or list(MEASURED_CAMPAIGNS):
        det = _campaign_block(metrics, key) or {}
        out[key] = (int(det.get("x") or 0), int(det.get("n") or 0))
    return out
