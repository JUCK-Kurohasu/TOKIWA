"""Metrics: compare what the pipeline produced (:class:`~tokiwa.eval.harness.RunResults`) with ground truth.

Attribution of an alert to labelled sessions: primarily through ``evidence_event_ids``; when an alert carries no
labelled evidence, through its ``source_ip`` (the simulator gives every session its own source address).

Definitions (requirements §7 評価指標):

* session detection rate — attack sessions with >= 1 attributed alert / attack sessions (also per profile);
* benign FPR — benign sessions with >= 1 attributed alert / benign sessions (any severity and >= medium);
* event recall — attack-labelled events that appear in some alert's evidence / attack events. Lower bound: windowed
  detectors cite a subset of the events, and evidence is capped per alert;
* alert precision — alerts attributed only to attack sessions / alerts attributed to anything;
* AI attribution — per session score = max(actor_session.ai_score, alert.ai_score, triage.ai_agent_likelihood);
  predicted AI when score >= ``detection.ai_agent_threshold`` or the sessionizer classified it ``ai_agent``.
  Precision / recall / F1 / ROC-AUC (Mann-Whitney) against ``actor == ai_agent``;
* LLM agreement — over triaged alerts/incidents: actor type, malicious verdict, AI verdict vs ground truth;
* cost — tokens and USD from ``llm_calls`` per alert / per triaged alert; latency — batch processing time
  (ingest -> alert) and alert -> triage.

Every rate also appears in ``intervals`` with its numerator, denominator and a 95 % Clopper–Pearson interval
(:mod:`tokiwa.eval.stats`); ``reference_only`` marks n < 30 (#175). The primary detection metric is the medium+
attack-session rate (any-severity is secondary: an info/low alert is not what an analyst acts on).
``by_generator`` splits sessions by where they came from (#174): ``scripted`` = simulator profiles that act out the
detection hypotheses (detectors were written and tuned against them), ``holdout`` = simulator profiles kept out of
tuning (``Profile.holdout``), ``artex`` = imported ARTEX recordings, ``other`` = anything else. Read the holdout /
artex rows as the generalisation estimate; the scripted rows mostly show the detectors recognise their own script.
``ai_attribution.per_profile`` gives the AI-flag rate per profile.
``campaigns`` (:mod:`tokiwa.eval.campaigns`) adds time-to-first-alert per attack session; ``triage_ablation``
(:mod:`tokiwa.eval.triage_ablation`) the AI attribution with the triage term fixed / removed (#238, #239).
``alerts.attributed_by_ip_fallback`` counts alerts tied to sessions only through ``source_ip``: that works because
the simulator gives every session its own address, and would not hold behind NAT / CDNs / rotating IPs.

``--llm mock`` measures nothing about an LLM (#176): the mock provider answers triage with the rule-based fallback
(``ai_agent_likelihood`` copies the alert's ``ai_score``), so the "LLM agreement" numbers are the rules agreeing with
themselves, every triage tier is the same rules (``by_tier`` reads ``rules(mock)``; the tier the pipeline asked
for stays in ``by_tier_requested``), the gateway books $0 and token counts are estimates (chars/4 in, 200 out).
For mock runs ``cost.estimated_cost_usd`` prices those estimated tokens with the configured price table — an order
of magnitude for "what would these calls cost live", not a measurement.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from tokiwa.eval.dataset import SessionTruth, Truth
from tokiwa.eval.harness import RunResults
from tokiwa.eval.profiles import HOLDOUT_PROFILES, PROFILES
from tokiwa.eval.stats import rate_summary
from tokiwa.llm.base import LLMUsage
from tokiwa.llm.pricing import estimate_cost

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

MOCK_TIER = "rules(mock)"
MOCK_LLM_CAVEAT = (
    "provider=mock: triage results are the rule-based fallback (ai_agent_likelihood copies the alert ai_score); "
    "LLM agreement is rule self-agreement, not LLM quality; prompt-injection robustness, refusals, real cost and "
    "latency are not measured"
)


def ratio(num: float, den: float) -> float | None:
    return round(num / den, 4) if den else None


def percentile(values: Sequence[float], pct: float) -> float | None:
    if not values:
        return None
    data = sorted(values)
    k = (len(data) - 1) * pct / 100.0
    lo, hi = int(k), min(int(k) + 1, len(data) - 1)
    return round(data[lo] + (data[hi] - data[lo]) * (k - lo), 4)


def roc_auc(positives: Sequence[float], negatives: Sequence[float]) -> float | None:
    """Probability a random positive scores higher than a random negative (ties count half)."""
    if not positives or not negatives:
        return None
    wins = 0.0
    for p in positives:
        for n in negatives:
            wins += 1.0 if p > n else (0.5 if p == n else 0.0)
    return round(wins / (len(positives) * len(negatives)), 4)


def binary_scores(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1: float | None = None
    if precision is not None and recall is not None:
        f1 = round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall, "f1": f1}


def _triage_result(record: Any) -> dict[str, Any] | None:
    if isinstance(record, dict):
        result = record.get("result")
        return result if isinstance(result, dict) else None
    return None


class _Attribution:
    def __init__(self, truth: Truth, res: RunResults) -> None:
        self.truth = truth
        self.res = res
        self.by_ip = truth.sessions_by_ip()
        self.alert_sessions: dict[str, set[str]] = {}
        self.session_alerts: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.ip_fallback: set[str] = set()  # alert ids attributed only through source_ip
        for a in res.alerts:
            names = self._sessions_for_alert(a)
            self.alert_sessions[a["id"]] = names
            for n in names:
                self.session_alerts[n].append(a)
        # pipeline session ids per labelled session (via the sessionizer's event.session_id)
        self.pipeline_sessions: dict[str, set[str]] = defaultdict(set)
        for ev in res.events:
            st = truth.session_of(ev["id"])
            if st is not None and ev.get("session_id"):
                self.pipeline_sessions[st.session].add(ev["session_id"])

    def _sessions_for_alert(self, alert: dict[str, Any]) -> set[str]:
        names: set[str] = set()
        for eid in alert.get("evidence_event_ids") or []:
            st = self.truth.session_of(eid)
            if st is not None:
                names.add(st.session)
        if not names and alert.get("source_ip"):
            names = {st.session for st in self.by_ip.get(alert["source_ip"], [])}
            if names:
                self.ip_fallback.add(alert["id"])
        return names

    def sessions_for_ips(self, ips: Iterable[str]) -> set[str]:
        return {st.session for ip in ips for st in self.by_ip.get(ip, [])}

    def truth_actor(self, names: set[str]) -> str | None:
        if not names:
            return None
        counts: Counter[str] = Counter()
        for n in names:
            st = self.truth.sessions[n]
            counts[st.actor] += len(st.event_ids)
        return counts.most_common(1)[0][0]


def _detection(truth: Truth, att: _Attribution) -> tuple[dict[str, Any], dict[str, Any]]:
    per_profile: dict[str, dict[str, Any]] = {}
    attack_total = attack_hit = attack_hit_med = benign_total = benign_hit = benign_hit_med = 0
    for st in truth.sessions.values():
        alerts = att.session_alerts.get(st.session, [])
        hit = bool(alerts)
        hit_med = any(_SEV_RANK.get(str(a.get("severity")), 0) >= 2 for a in alerts)
        row = per_profile.setdefault(
            st.profile,
            {
                "actor": st.actor,
                "sessions": 0,
                "detected": 0,
                "detected_medium_plus": 0,
                "alerts": 0,
            },
        )
        row["sessions"] += 1
        row["detected"] += int(hit)
        row["detected_medium_plus"] += int(hit_med)
        row["alerts"] += len(alerts)
        if st.is_attack:
            attack_total += 1
            attack_hit += int(hit)
            attack_hit_med += int(hit_med)
        else:
            benign_total += 1
            benign_hit += int(hit)
            benign_hit_med += int(hit_med)
    for row in per_profile.values():
        row["detection_rate"] = ratio(row["detected"], row["sessions"])
        row["detection_rate_medium_plus"] = ratio(row["detected_medium_plus"], row["sessions"])
    evidence: set[str] = set()
    for a in att.res.alerts:
        evidence.update(a.get("evidence_event_ids") or [])
    attack_events = [
        eid for eid, lb in truth.by_event.items() if lb["actor"] != "benign" and lb["attack"] != "none"
    ]
    benign_events = [eid for eid, lb in truth.by_event.items() if lb["actor"] == "benign"]
    attack_cited = sum(1 for e in attack_events if e in evidence)
    benign_cited = sum(1 for e in benign_events if e in evidence)
    detection = {
        "attack_sessions": attack_total,
        "attack_sessions_detected": attack_hit,
        "attack_session_rate": ratio(attack_hit, attack_total),
        "attack_sessions_detected_medium_plus": attack_hit_med,
        "attack_session_rate_medium_plus": ratio(attack_hit_med, attack_total),
        "benign_sessions": benign_total,
        "benign_sessions_alerted": benign_hit,
        "benign_session_fpr": ratio(benign_hit, benign_total),
        "benign_sessions_alerted_medium_plus": benign_hit_med,
        "benign_session_fpr_medium_plus": ratio(benign_hit_med, benign_total),
        "attack_events": len(attack_events),
        "attack_events_cited": attack_cited,
        "event_recall": ratio(attack_cited, len(attack_events)),
        "benign_events": len(benign_events),
        "benign_events_cited": benign_cited,
        "event_fpr": ratio(benign_cited, len(benign_events)),
    }
    return detection, dict(sorted(per_profile.items()))


def _alerts(truth: Truth, att: _Attribution) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    tp = fp = unattributed = 0
    per_rule: dict[str, dict[str, Any]] = {}
    for a in att.res.alerts:
        names = att.alert_sessions.get(a["id"], set())
        actors = {truth.sessions[n].actor for n in names}
        row = per_rule.setdefault(
            a["rule_id"],
            {
                "rule_id": a["rule_id"],
                "detector": a.get("detector"),
                "alerts": 0,
                "hits": 0,
                "tp": 0,
                "fp": 0,
                "unattributed": 0,
                "ip_fallback": 0,
                "actors": Counter(),
            },
        )
        row["alerts"] += 1
        row["hits"] += int(a.get("count") or 1)
        row["ip_fallback"] += int(a["id"] in att.ip_fallback)
        if not names:
            unattributed += 1
            row["unattributed"] += 1
        elif actors <= {"benign"}:
            fp += 1
            row["fp"] += 1
        else:
            tp += 1
            row["tp"] += 1
        for actor in actors:
            row["actors"][actor] += 1
    rules = []
    for row in sorted(per_rule.values(), key=lambda r: (-r["alerts"], r["rule_id"])):
        row["precision"] = ratio(row["tp"], row["tp"] + row["fp"])
        row["actors"] = dict(sorted(row["actors"].items()))
        rules.append(row)
    by_sev = Counter(str(a.get("severity")) for a in att.res.alerts)
    by_cat = Counter(str(a.get("category")) for a in att.res.alerts)
    by_det = Counter(str(a.get("detector") or a.get("rule_id")) for a in att.res.alerts)
    summary = {
        "total": len(att.res.alerts),
        "true_positive": tp,
        "false_positive": fp,
        "unattributed": unattributed,
        "attributed_by_ip_fallback": len(att.ip_fallback),
        "precision": ratio(tp, tp + fp),
        "by_severity": dict(sorted(by_sev.items())),
        "by_category": dict(sorted(by_cat.items())),
        "by_detector": dict(sorted(by_det.items())),
        "incidents": len(att.res.incidents),
    }
    return summary, rules


def _session_scores(st: SessionTruth, att: _Attribution) -> dict[str, Any]:
    rows = [s for s in att.res.sessions if s.get("id") in att.pipeline_sessions.get(st.session, set())]
    behaviour = max((float(s.get("ai_score") or 0.0) for s in rows), default=None)
    classes = [
        str(s.get("classification")) for s in sorted(rows, key=lambda r: -(r.get("request_count") or 0))
    ]
    alerts = att.session_alerts.get(st.session, [])
    alert_score = max((float(a["ai_score"]) for a in alerts if a.get("ai_score") is not None), default=None)
    triage_scores = []
    incident_ids = {a.get("incident_id") for a in alerts if a.get("incident_id")}
    for rec in [a.get("triage") for a in alerts] + [
        i.get("triage") for i in att.res.incidents if i.get("id") in incident_ids
    ]:
        result = _triage_result(rec)
        if result and result.get("ai_agent_likelihood") is not None:
            triage_scores.append(float(result["ai_agent_likelihood"]))
    triage = max(triage_scores, default=None)
    available = [s for s in (behaviour, alert_score, triage) if s is not None]
    return {
        "behaviour": behaviour,
        "alert": alert_score,
        "triage": triage,
        "combined": max(available, default=0.0),
        "classification": classes[0] if classes else None,
        "classifications": sorted(set(classes)),
    }


def _ai_attribution(truth: Truth, att: _Attribution, threshold: float) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    scores: dict[str, dict[str, list[float]]] = {
        k: {"pos": [], "neg": []} for k in ("combined", "behaviour", "alert", "triage")
    }
    confusion: dict[str, Counter[str]] = defaultdict(Counter)
    per_session = []
    attack_only: dict[str, list[float]] = {"pos": [], "neg": []}
    for st in sorted(truth.sessions.values(), key=lambda s: s.session):
        sc = _session_scores(st, att)
        predicted = sc["combined"] >= threshold or "ai_agent" in sc["classifications"]
        if st.is_ai:
            attack_only["pos"].append(float(sc["combined"] or 0.0))
        elif st.is_attack:
            attack_only["neg"].append(float(sc["combined"] or 0.0))
        if st.is_ai:
            tp, fn = tp + int(predicted), fn + int(not predicted)
        else:
            fp, tn = fp + int(predicted), tn + int(not predicted)
        for key in scores:
            value = sc[key]
            if key == "combined" or value is not None:
                scores[key]["pos" if st.is_ai else "neg"].append(float(value or 0.0))
        pred_class = sc["classification"] or ("ai_agent" if predicted else "unknown")
        confusion[st.actor][pred_class] += 1
        per_session.append(
            {
                "session": st.session,
                "actor": st.actor,
                "profile": st.profile,
                "predicted_ai": predicted,
                **{k: sc[k] for k in scores},
            }
        )
    out = binary_scores(tp, fp, fn, tn)
    out["fpr"] = ratio(fp, fp + tn)
    out["threshold"] = threshold
    out["auc"] = roc_auc(scores["combined"]["pos"], scores["combined"]["neg"])
    out["auc_positives"] = len(scores["combined"]["pos"])
    out["auc_negatives"] = len(scores["combined"]["neg"])
    out["auc_by_source"] = {k: roc_auc(v["pos"], v["neg"]) for k, v in scores.items() if k != "combined"}
    # #174 (4): AI vs other *attackers* only. Benign sessions are easy negatives that inflate the AUC above.
    out["auc_attack_only"] = roc_auc(attack_only["pos"], attack_only["neg"])
    out["auc_attack_only_negatives"] = len(attack_only["neg"])
    out["confusion"] = {actor: dict(sorted(c.items())) for actor, c in sorted(confusion.items())}
    per_profile: dict[str, dict[str, Any]] = {}
    for row in per_session:
        pp = per_profile.setdefault(
            row["profile"], {"actor": row["actor"], "sessions": 0, "predicted_ai": 0, "holdout": False}
        )
        pp["sessions"] += 1
        pp["predicted_ai"] += int(row["predicted_ai"])
        pp["holdout"] = generator_of(row["profile"]) != "scripted"
    for pp in per_profile.values():
        pp["predicted_ai_rate"] = ratio(pp["predicted_ai"], pp["sessions"])
    out["per_profile"] = dict(sorted(per_profile.items()))
    out["sessions"] = per_session
    return out


def generator_of(profile: str) -> str:
    """Which generator produced a labelled session (see module docstring)."""
    if profile in HOLDOUT_PROFILES:
        return "holdout"
    if profile == "artex":
        return "artex"
    if profile in PROFILES:
        return "scripted"
    return "other"


def _by_generator(truth: Truth, att: _Attribution, ai: dict[str, Any]) -> dict[str, dict[str, Any]]:
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    for row in ai["sessions"]:
        st = truth.sessions[row["session"]]
        c = counts[generator_of(st.profile)]
        c["sessions"] += 1
        if st.is_attack:
            alerts = att.session_alerts.get(st.session, [])
            c["attack_sessions"] += 1
            c["attack_detected_medium_plus"] += int(
                any(_SEV_RANK.get(str(a.get("severity")), 0) >= 2 for a in alerts)
            )
        if st.is_ai:
            c["ai_sessions"] += 1
            c["ai_flagged"] += int(row["predicted_ai"])
        else:
            c["non_ai_sessions"] += 1
            c["non_ai_flagged_ai"] += int(row["predicted_ai"])
    out: dict[str, dict[str, Any]] = {}
    for gen, c in sorted(counts.items()):
        out[gen] = {
            **{k: c[k] for k in ("sessions", "attack_sessions", "ai_sessions", "non_ai_sessions")},
            "attack_detection_medium_plus": rate_summary(
                c["attack_detected_medium_plus"], c["attack_sessions"]
            ),
            "ai_recall": rate_summary(c["ai_flagged"], c["ai_sessions"]),
            "ai_fpr": rate_summary(c["non_ai_flagged_ai"], c["non_ai_sessions"]),
        }
    return out


def _llm(truth: Truth, att: _Attribution, threshold: float) -> dict[str, Any]:
    judged = actor_ok = verdict_ok = ai_ok = 0
    by_tier: Counter[str] = Counter()
    items: list[tuple[dict[str, Any] | None, set[str]]] = [
        (a.get("triage"), att.alert_sessions.get(a["id"], set())) for a in att.res.alerts
    ]
    items += [(i.get("triage"), att.sessions_for_ips(i.get("source_ips") or [])) for i in att.res.incidents]
    triaged = 0
    for record, names in items:
        result = _triage_result(record)
        if result is None:
            continue
        triaged += 1
        by_tier[str(record.get("tier") if isinstance(record, dict) else "?")] += 1
        actor = att.truth_actor(names)
        if actor is None:
            continue
        judged += 1
        actor_ok += int(result.get("actor_type") == actor)
        malicious = result.get("actor_type") != "benign" and float(result.get("confidence") or 0.0) >= 0.5
        verdict_ok += int(malicious == (actor != "benign"))
        ai_ok += int((float(result.get("ai_agent_likelihood") or 0.0) >= threshold) == (actor == "ai_agent"))
    mock = att.res.llm_provider == "mock"
    return {
        "provider": att.res.llm_provider,
        "measures_llm": not mock,
        "caveat": MOCK_LLM_CAVEAT if mock else None,
        "triaged": triaged,
        "judged_against_truth": judged,
        "by_tier": {MOCK_TIER: triaged} if mock and triaged else dict(sorted(by_tier.items())),
        "by_tier_requested": dict(sorted(by_tier.items())),
        "actor_agreement": ratio(actor_ok, judged),
        "verdict_agreement": ratio(verdict_ok, judged),
        "ai_agreement": ratio(ai_ok, judged),
        "actor_agreed": actor_ok,
        "verdict_agreed": verdict_ok,
        "ai_agreed": ai_ok,
    }


def _cost(res: RunResults, triaged: int) -> dict[str, Any]:
    calls = res.llm_calls
    cost = sum(float(c.get("cost_usd") or 0.0) for c in calls)
    tin = sum(int(c.get("input_tokens") or 0) for c in calls)
    tout = sum(int(c.get("output_tokens") or 0) for c in calls)
    n_alerts = len(res.alerts)
    estimated: float | None = None
    by_model_est: dict[str, float] = {}
    if res.llm_provider == "mock":
        for c in calls:
            model = str(c.get("model") or "")
            usage = LLMUsage(
                input_tokens=int(c.get("input_tokens") or 0),
                output_tokens=int(c.get("output_tokens") or 0),
                cache_read_tokens=int(c.get("cache_read_tokens") or 0),
                cache_write_tokens=int(c.get("cache_write_tokens") or 0),
            )
            by_model_est[model] = by_model_est.get(model, 0.0) + estimate_cost(model, usage, res.llm_pricing)
        estimated = round(sum(by_model_est.values()), 6)
    return {
        "provider": res.llm_provider,
        "estimated_cost_usd": estimated,
        "estimated_cost_by_model_usd": {k: round(v, 6) for k, v in sorted(by_model_est.items())} or None,
        "estimated_cost_basis": (
            "mock token estimates (input chars/4, output fixed 200) x price table (tokiwa.llm.pricing + "
            "llm.pricing overrides) for the model each call would have used; verify the prices before relying on it"
            if estimated is not None
            else None
        ),
        "by_model": dict(sorted(Counter(str(c.get("model")) for c in calls).items())),
        "llm_calls": len(calls),
        "by_status": dict(sorted(Counter(str(c.get("status")) for c in calls).items())),
        "by_purpose": dict(sorted(Counter(str(c.get("purpose")) for c in calls).items())),
        "input_tokens": tin,
        "output_tokens": tout,
        "cost_usd": round(cost, 6),
        "cost_per_alert_usd": round(cost / n_alerts, 6) if n_alerts else None,
        "tokens_per_alert": round((tin + tout) / n_alerts, 1) if n_alerts else None,
        "cost_per_triaged_usd": round(cost / triaged, 6) if triaged else None,
    }


def _latency(res: RunResults) -> dict[str, Any]:
    events = sum(res.batch_sizes)
    per_event = [ms / n for ms, n in zip(res.batch_latencies_ms, res.batch_sizes, strict=True) if n]
    return {
        "batches": len(res.batch_sizes),
        "events": events,
        "replay_seconds": round(res.replay_seconds, 3),
        "throughput_eps": round(events / res.replay_seconds, 1) if res.replay_seconds else None,
        "batch_p50_ms": percentile(res.batch_latencies_ms, 50),
        "batch_p95_ms": percentile(res.batch_latencies_ms, 95),
        "batch_max_ms": round(max(res.batch_latencies_ms), 3) if res.batch_latencies_ms else None,
        "per_event_mean_ms": round(statistics.fmean(per_event), 4) if per_event else None,
        "triage_samples": len(res.triage_latencies_s),
        "triage_source": res.triage_latency_source,
        "triage_p50_s": percentile(res.triage_latencies_s, 50),
        "triage_p95_s": percentile(res.triage_latencies_s, 95),
        "triage_max_s": round(max(res.triage_latencies_s), 3) if res.triage_latencies_s else None,
        "drain_seconds": round(res.drain_seconds, 3),
    }


def _intervals(
    det: dict[str, Any],
    per_profile: dict[str, dict[str, Any]],
    alerts: dict[str, Any],
    ai: dict[str, Any],
    llm: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Numerator / denominator / 95 % interval for every rate, keyed by its metric path."""
    out: dict[str, dict[str, Any]] = {
        "detection.attack_session_rate_medium_plus": rate_summary(
            det["attack_sessions_detected_medium_plus"], det["attack_sessions"]
        ),
        "detection.attack_session_rate": rate_summary(
            det["attack_sessions_detected"], det["attack_sessions"]
        ),
        "detection.benign_session_fpr_medium_plus": rate_summary(
            det["benign_sessions_alerted_medium_plus"], det["benign_sessions"]
        ),
        "detection.benign_session_fpr": rate_summary(det["benign_sessions_alerted"], det["benign_sessions"]),
        # events are clustered by session: the binomial interval is too narrow for these two
        "detection.event_recall": {
            **rate_summary(det["attack_events_cited"], det["attack_events"]),
            "clustered": True,
        },
        "detection.event_fpr": {
            **rate_summary(det["benign_events_cited"], det["benign_events"]),
            "clustered": True,
        },
        "alerts.precision": rate_summary(
            alerts["true_positive"], alerts["true_positive"] + alerts["false_positive"]
        ),
        "ai_attribution.precision": rate_summary(ai["tp"], ai["tp"] + ai["fp"]),
        "ai_attribution.recall": rate_summary(ai["tp"], ai["tp"] + ai["fn"]),
        "ai_attribution.fpr": rate_summary(ai["fp"], ai["fp"] + ai["tn"]),
        "llm.actor_agreement": rate_summary(llm["actor_agreed"], llm["judged_against_truth"]),
        "llm.verdict_agreement": rate_summary(llm["verdict_agreed"], llm["judged_against_truth"]),
        "llm.ai_agreement": rate_summary(llm["ai_agreed"], llm["judged_against_truth"]),
    }
    for name, row in per_profile.items():
        out[f"per_profile.{name}.detection_rate_medium_plus"] = rate_summary(
            row["detected_medium_plus"], row["sessions"]
        )
        out[f"per_profile.{name}.detection_rate"] = rate_summary(row["detected"], row["sessions"])
    return out


def compute_metrics(truth: Truth, res: RunResults, *, ai_threshold: float | None = None) -> dict[str, Any]:
    threshold = res.ai_agent_threshold if ai_threshold is None else ai_threshold
    att = _Attribution(truth, res)
    detection, per_profile = _detection(truth, att)
    alerts, per_rule = _alerts(truth, att)
    llm = _llm(truth, att, threshold)
    ai = _ai_attribution(truth, att, threshold)
    # imported here: both modules import this one for the shared attribution helpers
    from tokiwa.eval.campaigns import campaign_metrics
    from tokiwa.eval.triage_ablation import triage_ablation

    return {
        "detection": detection,
        "per_profile": per_profile,
        "alerts": alerts,
        "per_detector": per_rule,
        "ai_attribution": ai,
        "llm": llm,
        "intervals": _intervals(detection, per_profile, alerts, ai, llm),
        "by_generator": _by_generator(truth, att, ai),
        "campaigns": campaign_metrics(truth, att.session_alerts, res, generator_of),
        "triage_ablation": triage_ablation(truth, att, res, threshold),
        "cost": _cost(res, llm["triaged"]),
        "latency": _latency(res),
        "pipeline": {
            "detectors_registered": res.detectors_registered,
            "detectors_enabled": res.detectors_enabled,
            "enrichers": res.enrichers,
            "sigma_rules_loaded": res.sigma_rules_loaded,
            "sigma_rule_dirs_missing": res.sigma_rule_dirs_missing,
            "actor_sessions": len(res.sessions),
            "events_stored": len(res.events),
            "notes": res.notes,
        },
    }
