"""Time-to-first-alert per campaign (#238 (5)): synthetic results, no replay."""

from __future__ import annotations

from typing import Any

from tokiwa.eval.campaigns import campaign_metrics, campaign_times
from tokiwa.eval.dataset import SessionTruth, Truth
from tokiwa.eval.harness import RunResults
from tokiwa.eval.metrics import generator_of

T0 = 1_000_000.0
SHIFT = 500.0  # the replay rebases the dataset clock; delays must not depend on it


def _session(name: str, profile: str, actor: str, start: float, attack_start: float | None) -> SessionTruth:
    return SessionTruth(
        session=name,
        actor=actor,
        profile=profile,
        first_ts=start,
        last_ts=start + 100,
        first_attack_ts=attack_start,
    )


def _res(times: dict[str, dict[str, float]]) -> RunResults:
    return RunResults(rebase_shift_s=SHIFT, alert_sim_times=times)


def _alert(aid: str, severity: str, incident: str | None = None) -> dict[str, Any]:
    return {"id": aid, "severity": severity, "incident_id": incident}


def test_delays_are_measured_from_the_first_attack_event_in_dataset_time() -> None:
    st = _session("s1", "scanner", "automated_scanner", T0, T0 + 10)
    res = _res(
        {
            "a1": {"first": T0 + SHIFT + 12.5},  # low alert 2.5 s after the attack started
            "a2": {"first": T0 + SHIFT + 12.5, "medium_plus": T0 + SHIFT + 40.0},  # escalated at 30 s
        }
    )
    out = campaign_times(st, [_alert("a1", "low", "inc1"), _alert("a2", "high")], res)
    assert out["time_to_first_alert"] == 2.5
    assert out["time_to_first_medium"] == 30.0  # the escalation time, not the creation time of the alert
    assert out["time_to_incident"] == 2.5  # only a1 is linked to an incident
    assert out["before_start"] is False


def test_never_detected_has_no_delay_and_an_alert_before_the_attack_counts_as_zero() -> None:
    st = _session("s1", "ai_agent", "ai_agent", T0, T0 + 10)
    none = campaign_times(st, [], _res({}))
    assert none["time_to_first_alert"] is None and none["time_to_first_medium"] is None
    early = campaign_times(
        st, [_alert("a", "medium")], _res({"a": {"first": T0 + SHIFT + 4, "medium_plus": T0 + SHIFT + 4}})
    )
    assert early["time_to_first_medium"] == 0.0 and early["before_start"] is True


def test_medium_without_a_seen_escalation_falls_back_to_the_first_time() -> None:
    st = _session("s1", "ai_agent", "ai_agent", T0, None)  # no attack label: measured from the first event
    out = campaign_times(st, [_alert("a", "high")], _res({"a": {"first": T0 + SHIFT + 7}}))
    assert out["time_to_first_medium"] == 7.0


def test_aggregates_cover_only_attack_sessions_and_report_the_undetected_share() -> None:
    sessions = {
        "ai-1": _session("ai-1", "ai_agent", "ai_agent", T0, T0),
        "ai-2": _session("ai-2", "ai_agent", "ai_agent", T0, T0),
        "ai-3": _session("ai-3", "api_only_agent", "ai_agent", T0, T0),
        "b-1": _session("b-1", "benign_browser", "benign", T0, None),
    }
    times = {
        "x1": {"first": T0 + SHIFT + 2, "medium_plus": T0 + SHIFT + 2},
        "x2": {"first": T0 + SHIFT + 10, "medium_plus": T0 + SHIFT + 10},
        "fp": {"first": T0 + SHIFT + 1, "medium_plus": T0 + SHIFT + 1},
    }
    session_alerts = {
        "ai-1": [_alert("x1", "medium", "i1")],
        "ai-2": [_alert("x2", "high", "i2")],
        "b-1": [_alert("fp", "medium")],
    }
    out = campaign_metrics(Truth(by_event={}, sessions=sessions), session_alerts, _res(times), generator_of)
    ov = out["overall"]
    assert ov["campaigns"] == 3  # the benign session is not a campaign
    assert (ov["detected_medium_plus"]["x"], ov["detected_medium_plus"]["n"]) == (2, 3)
    assert ov["time_to_first_medium_s"]["median"] == 6.0 and ov["time_to_first_medium_s"]["n"] == 2
    assert ov["time_to_first_medium_s"]["p90"] == 9.2
    assert out["by_profile"]["api_only_agent"]["detected_medium_plus"]["x"] == 0
    assert set(out["by_generator"]) == {"scripted", "holdout"}
