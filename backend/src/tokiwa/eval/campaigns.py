"""Campaign-level detection: how fast is an attack noticed? (#238 (5))

"Campaign" here means a *labelled attack session* of the dataset (one simulated attacker run from one source address;
every profile except ``benign_browser`` and the NAT profiles). It is not the ``enrich/campaign.py`` grouping, which
is a server-side prefix heuristic and not used here.

Per campaign, times are measured from the first attack-labelled event (the start of the attack; ``first_ts`` when no
event carries an attack label) in **dataset time**, not wall clock (the replay runs faster than real time):

* ``time_to_first_alert``  — to the first attributed alert of any severity;
* ``time_to_first_medium`` — to the first attributed alert that reached medium or higher (the primary detection
  level, see ``metrics.py``). An alert that was raised at low and escalated later counts from the escalation;
* ``time_to_incident``     — to the first attributed alert that was linked to an incident.

Resolution and caveats (read before quoting a number):

* Alert times come from :class:`tokiwa.eval.harness._SimTimeRecorder`: the replay batch (1 s window) in which the
  alert was published, refined to its latest evidence event of that batch. Resolution is about one second.
* Incident linking happens asynchronously in the pipeline (correlation handlers). Its latency is **excluded**: the
  incident time is the time of the alert that got linked, not the moment the correlation task ran (which depends on
  the speed of the machine running the replay).
* Only detected campaigns have a delay; the distribution (median / p90) is over those, and the share that was
  never detected is reported next to it (``detected_*`` rates). A median over detected campaigns flatters a
  detector that misses the slow ones.
* An alert dated before the attack's first labelled event (an earlier benign-looking request already alerted) counts
  as 0 s and is counted in ``alert_before_attack_start``.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping
from typing import Any

from tokiwa.eval.dataset import SessionTruth, Truth
from tokiwa.eval.harness import RunResults
from tokiwa.eval.stats import distribution, rate_summary

_MEDIUM_PLUS = frozenset({"medium", "high", "critical"})


def _start(st: SessionTruth) -> float | None:
    return st.first_attack_ts if st.first_attack_ts is not None else st.first_ts


def campaign_times(
    st: SessionTruth, alerts: list[dict[str, Any]], res: RunResults
) -> dict[str, float | bool | None]:
    """Delays (seconds) of one campaign; None where it never happened (or the dataset has no timestamps)."""
    start = _start(st)
    out: dict[str, float | bool | None] = {
        "time_to_first_alert": None,
        "time_to_first_medium": None,
        "time_to_incident": None,
        "before_start": False,
    }
    if start is None:
        return out
    t0 = start + res.rebase_shift_s
    firsts: list[float] = []
    mediums: list[float] = []
    incidents: list[float] = []
    for a in alerts:
        rec = res.alert_sim_times.get(str(a.get("id")))
        if not rec:
            continue
        t_first = rec["first"]
        firsts.append(t_first)
        if "medium_plus" in rec:
            mediums.append(rec["medium_plus"])
        elif str(a.get("severity")) in _MEDIUM_PLUS:  # became medium+ without a publish we saw
            mediums.append(t_first)
        if a.get("incident_id"):
            incidents.append(t_first)

    def delay(times: list[float]) -> float | None:
        if not times:
            return None
        d = min(times) - t0
        if d < 0:
            out["before_start"] = True
        return round(max(0.0, d), 3)

    out["time_to_first_alert"] = delay(firsts)
    out["time_to_first_medium"] = delay(mediums)
    out["time_to_incident"] = delay(incidents)
    return out


def _block(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    first = [r["time_to_first_alert"] for r in rows if r["time_to_first_alert"] is not None]
    med = [r["time_to_first_medium"] for r in rows if r["time_to_first_medium"] is not None]
    inc = [r["time_to_incident"] for r in rows if r["time_to_incident"] is not None]
    return {
        "campaigns": n,
        "detected_any": rate_summary(len(first), n),
        "detected_medium_plus": rate_summary(len(med), n),
        "with_incident": rate_summary(len(inc), n),
        "time_to_first_alert_s": distribution(first),
        "time_to_first_medium_s": distribution(med),
        "time_to_incident_s": distribution(inc),
        "alert_before_attack_start": sum(1 for r in rows if r["before_start"]),
    }


def campaign_metrics(
    truth: Truth,
    session_alerts: Mapping[str, list[dict[str, Any]]],
    res: RunResults,
    generator_of: Callable[[str], str],
) -> dict[str, Any]:
    """``metrics["campaigns"]``: overall, per profile and per generator (scripted / holdout / artex)."""
    rows: list[tuple[SessionTruth, dict[str, Any]]] = []
    for st in sorted(truth.sessions.values(), key=lambda s: s.session):
        if not st.is_attack:
            continue
        rows.append((st, campaign_times(st, session_alerts.get(st.session, []), res)))
    by_profile: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_gen: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for st, r in rows:
        by_profile[st.profile].append(r)
        by_gen[generator_of(st.profile)].append(r)
    return {
        "definition": (
            "campaign = labelled attack session; delays in dataset time from the first attack-labelled event; "
            "~1 s resolution (replay batch); incident correlation latency excluded; delay distributions are over "
            "detected campaigns only"
        ),
        "overall": _block([r for _, r in rows]),
        "by_profile": {k: _block(v) for k, v in sorted(by_profile.items())},
        "by_generator": {k: _block(v) for k, v in sorted(by_gen.items())},
    }
