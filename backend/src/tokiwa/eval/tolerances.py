"""Per-profile tolerances for the CI evaluation (#127 / #174 (5)).

The CI dataset (``--profile ci``, :data:`CI_MIX` with :data:`CI_SEED`) has at least 30 sessions per AI holdout
variant, so every number has a usable interval. Each tolerance is the **measured** value of that dataset minus a
margin (the lower end of its 95 % Clopper–Pearson interval, rounded down), never a target: the holdout profiles
were not tuned against and several sit near zero on purpose (#43, #114). A run below a floor (or above a ceiling
for the benign profiles) is a regression; a run far above a floor is good news — re-measure and raise the floor.

Measured 2026-12-03 (seed 7, mock LLM, full triage drain): see ``MEASURED`` and HANDOFF.md.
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
    # negatives and the scripted reference
    "benign_browser": 30,
    "nat_scripted_users": 10,
    "nat_browsers": 10,
    "scanner": 5,
    "human_attacker": 5,
    "llm_app_attacker": 3,
    "ai_agent": 10,
}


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
    "llm_app_attacker": (0, 3, 3),
    "llm_tool_chain": (21, 30, 30),
    "mcp_fetch_agent": (30, 30, 30),
    "nat_browsers": (0, 0, 10),
    "nat_scripted_users": (0, 0, 10),
    "scanner": (1, 5, 5),
    "slow_rotating_agent": (7, 30, 30),
    "ua_rotating_agent": (30, 30, 30),
}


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


def _value(metrics: dict[str, Any], profile: str) -> tuple[float | None, float | None, int]:
    ai = (metrics.get("ai_attribution") or {}).get("per_profile", {}).get(profile) or {}
    det = (metrics.get("per_profile") or {}).get(profile) or {}
    n = int(ai.get("sessions") or det.get("sessions") or 0)
    ai_rate = (ai.get("predicted_ai") or 0) / n if n else None
    det_rate = (det.get("detected_medium_plus") or 0) / n if n else None
    return ai_rate, det_rate, n


def check(metrics: dict[str, Any], tolerances: dict[str, Tolerance] | None = None) -> list[str]:
    """Violations of the tolerances (empty = pass). A profile missing from the run is a violation too."""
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
