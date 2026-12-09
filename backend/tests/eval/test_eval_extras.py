"""#238 / #222 / #239 end to end on tiny datasets (mock LLM): campaign times from a real replay, the report sections,
ablation hooks, multi-seed aggregation, the ratio sweep and the live-run session cap."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tokiwa.aidetect.scoring import ablated_signals, known_signals, score_features, signals
from tokiwa.config import Settings
from tokiwa.eval.ablation import (
    UA_HEADER_SIGNALS,
    build_table,
    check_signal_names,
    default_variants,
    paired_flips,
    select_variants,
    sign_test_p,
)
from tokiwa.eval.dataset import generate_events, write_dataset
from tokiwa.eval.harness import ReplayOptions, strip_ua_headers
from tokiwa.eval.multiseed import aggregate, parse_seeds, run_multiseed
from tokiwa.eval.report import comparability_mismatches, run_evaluation
from tokiwa.eval.sweep import run_ratio_sweep

TINY = {"ai_agent": 1, "scanner": 1, "benign_browser": 1}


@pytest.fixture
async def tiny_run(settings: Settings, tmp_path: Path) -> dict:
    ds = tmp_path / "tiny.jsonl"
    write_dataset(ds, await generate_events(TINY, seed=4), {"seed": 4})
    doc = await run_evaluation(ds, tmp_path / "run", ReplayOptions(llm="mock"))
    doc["_dataset"] = ds
    doc["_report"] = (tmp_path / "run" / "report.md").read_text(encoding="utf-8")
    return doc


async def test_campaign_times_and_triage_ablation_come_out_of_a_real_replay(tiny_run: dict) -> None:
    m = tiny_run["metrics"]
    camp = m["campaigns"]["overall"]
    assert camp["campaigns"] == 2  # ai_agent + scanner; the benign session is not a campaign
    assert camp["detected_medium_plus"]["x"] == 2
    med = camp["time_to_first_medium_s"]
    # dataset time: a few minutes at most, not the wall clock of the replay and not a rebasing artefact (hours / days)
    assert med["n"] == 2 and 0.0 <= med["median"] <= 600.0 and med["max"] <= 900.0
    assert camp["with_incident"]["x"] >= 1
    ab = m["triage_ablation"]
    assert ab["measures_llm"] is False and "mock" in ab["caveat"]
    pa = ab["paired_auc"]
    # mock triage copies the alert score, so on the sessions that have a triage result the two AUCs are the same
    assert pa["sessions_with_triage"] >= 2 and pa["triage"] == pa["alert"]
    assert ab["variants"]["triage_all_benign"] == ab["variants"]["behaviour_alert"]
    report = tiny_run["_report"]
    assert "## Campaigns: time to first alert" in report and "## Triage ablation" in report
    # the options that were not used leave no trace in the comparability record (old baselines stay comparable)
    assert set(tiny_run["comparability"]["replay"]) == {"speed", "batch_window_seconds", "batch_size"}


async def test_ablated_run_is_not_comparable_with_a_plain_one(
    settings: Settings, tiny_run: dict, tmp_path: Path
) -> None:
    doc = await run_evaluation(
        tiny_run["_dataset"],
        tmp_path / "ablated",
        ReplayOptions(llm="mock", ablate_signals=("automation_client",), strip_ua_headers=True),
    )
    mism = comparability_mismatches(doc, tiny_run)
    assert any("ablate_signals" in x for x in mism) and any("strip_ua_headers" in x for x in mism)
    assert any("strip_ua_headers" in n for n in doc["metrics"]["pipeline"]["notes"])


def test_ablation_hook_zeroes_only_the_named_signals_and_restores_them() -> None:
    feats = {
        "n_requests": 30,
        "client_family": "http-library",
        "header_anomalies": ["empty_user_agent"],
        "llm_sdk_headers": ["x-stainless-lang"],
        "attack_requests": 5,
    }
    plain = signals(feats)
    assert plain["automation_client"] == 1.0 and plain["llm_sdk_headers"] == 1.0
    base = score_features(feats).ai_score
    with ablated_signals(["automation_client", "llm_sdk_headers"]):
        off = signals(feats)
        assert off["automation_client"] == 0.0 and off["llm_sdk_headers"] == 0.0
        assert off["attack_payloads"] == plain["attack_payloads"]  # nothing else moves
        assert score_features(feats).ai_score < base
    assert signals(feats) == plain  # restored
    with pytest.raises(ValueError), ablated_signals(["no_such_signal"]):
        pass
    assert set(UA_HEADER_SIGNALS) <= known_signals()
    check_signal_names()


def test_ablation_variants_and_paired_statistics() -> None:
    names = default_variants()
    assert {"baseline", "no_ua_header_signals", "strip_ua_headers"} <= set(names)
    assert all(f"no_{s}" in names for s in UA_HEADER_SIGNALS)
    assert "baseline" in select_variants(["strip_ua_headers"]) and len(select_variants([])) == len(names)
    with pytest.raises(ValueError):
        select_variants(["nope"])
    assert sign_test_p(0, 0) is None and sign_test_p(5, 0) == 0.0625 and sign_test_p(2, 2) == 1.0

    def summary(flagged: list[str], recall_x: int) -> dict:
        rs = {"x": recall_x, "n": 4, "value": recall_x / 4}
        return {
            "ai_recall": rs,
            "ai_recall_holdout": rs,
            "ai_fpr": {"x": 0, "n": 4, "value": 0.0},
            "ai_precision": rs,
            "detection_medium_plus": rs,
            "benign_fpr_medium_plus": {"x": 0, "n": 4, "value": 0.0},
            "auc": 0.9,
            "auc_attack_only": 0.8 - 0.1 * (4 - recall_x),
            "alerts": 3,
            "ai_flag_rate_by_profile": {},
            "ai_flagged_sessions": flagged,
            "ai_sessions": ["a1", "a2", "a3", "a4"],
            "notes": [],
        }

    base, var = summary(["a1", "a2", "a3", "a4", "h1"], 4), summary(["a1", "a2", "h1", "h2"], 2)
    flips = paired_flips(base, var)
    assert (flips["ai_sessions_lost"], flips["ai_sessions_gained"]) == (2, 0)
    assert (flips["non_ai_newly_flagged"], flips["non_ai_no_longer_flagged"]) == (1, 0)
    row = build_table({"baseline": base, "no_x": var})[1]
    assert row["delta"]["ai_recall"] == -0.5 and row["delta"]["auc_attack_only"] == pytest.approx(-0.2)


async def test_strip_ua_headers_removes_only_fingerprint_headers() -> None:
    events = await generate_events({"ai_agent": 1}, seed=1)
    kept_before = {k for e in events if e.http for k in e.http.headers if k == "x-debug-auth"}
    changed = strip_ua_headers(events)
    assert changed == len(events)
    for e in events:
        assert e.http is not None and e.http.user_agent is None and not e.http.header_order
        assert not any(
            k in e.http.headers for k in ("user-agent", "accept", "accept-language", "sec-fetch-mode")
        )
    assert {
        k for e in events if e.http for k in e.http.headers if k == "x-debug-auth"
    } == kept_before  # canary stays


def test_multiseed_aggregation_means_sd_and_pooled_counts() -> None:
    def metrics(x: int, auc: float) -> dict:
        return {
            "intervals": {"detection.attack_session_rate_medium_plus": {"x": x, "n": 10}},
            "ai_attribution": {"auc": auc},
        }

    rows = aggregate({1: metrics(8, 0.9), 2: metrics(10, 0.8), 3: metrics(9, 0.7)})
    det = next(r for r in rows if r["path"].endswith("attack_session_rate_medium_plus"))
    assert det["seeds_with_value"] == 3 and det["mean"] == 0.9 and det["sd"] == 0.1  # sample SD
    assert (det["pooled"]["x"], det["pooled"]["n"]) == (27, 30)
    auc = next(r for r in rows if r["path"] == "ai_attribution.auc")
    assert auc["mean"] == 0.8 and auc["sd"] == 0.1 and "pooled" not in auc
    missing = next(r for r in rows if r["path"].startswith("campaigns"))
    assert missing["mean"] is None and missing["seeds_with_value"] == 0
    assert parse_seeds("7,9-11") == [7, 9, 10, 11]
    with pytest.raises(ValueError):
        parse_seeds(" ")


async def test_multiseed_and_ratio_sweep_run_on_tiny_mixes(settings: Settings, tmp_path: Path) -> None:
    ms = await run_multiseed({"ai_agent": 1, "benign_browser": 1}, [1, 2], tmp_path / "ms")
    assert ms["n_seeds"] == 2 and (tmp_path / "ms" / "seeds.md").is_file()
    assert (tmp_path / "ms" / "seed-1" / "run" / "metrics.json").is_file()
    assert not (tmp_path / "ms" / "seed-1" / "dataset.jsonl").exists()
    text = (tmp_path / "ms" / "seeds.md").read_text(encoding="utf-8")
    assert "**2 seed(s)**" in text and "n−1" in text
    rs = await run_ratio_sweep({"ai_agent": 1}, [0.5, 0.75], seed=3, out_dir=tmp_path / "rs")
    assert [p["benign_sessions"] for p in rs["points"]] == [1, 3]
    assert all(p["attack_sessions"] == 1 for p in rs["points"])
    assert json.loads((tmp_path / "rs" / "ratio-sweep.json").read_text())["seed"] == 3


async def test_max_sessions_caps_a_run_and_is_recorded(settings: Settings, tmp_path: Path) -> None:
    ds = tmp_path / "ds.jsonl"
    write_dataset(
        ds, await generate_events({"ai_agent": 2, "scanner": 2, "benign_browser": 2}, seed=6), {"seed": 6}
    )
    doc = await run_evaluation(ds, tmp_path / "capped", ReplayOptions(llm="mock"), max_sessions=3)
    assert doc["dataset"]["sessions"] == 3 and doc["run"]["sample"]["sessions_before"] == 6
    assert doc["comparability"]["replay"]["max_sessions"] == 3
    assert any("sampled 3 of 6 sessions" in n for n in doc["metrics"]["pipeline"]["notes"])
    assert set(doc["dataset"]["sessions_by_profile"]) == {"ai_agent", "scanner", "benign_browser"}


async def test_live_run_is_capped_by_default_and_refuses_without_a_provider(
    settings: Settings, tmp_path: Path
) -> None:
    import asyncio

    from typer.testing import CliRunner

    from tokiwa.eval.cli import LIVE_DEFAULT_MAX_SESSIONS, app

    ds = tmp_path / "ds.jsonl"
    write_dataset(ds, await generate_events({"ai_agent": 1}, seed=2), {"seed": 2})
    runner = CliRunner()
    # no budget -> refused before anything is sent
    r = await asyncio.to_thread(
        runner.invoke, app, ["run", "--dataset", str(ds), "--llm", "live", "--out", str(tmp_path / "x")]
    )
    assert r.exit_code == 2
    # with a budget the session cap is announced; with no provider configured the run still refuses (no silent mock)
    args = ["run", "--dataset", str(ds), "--llm", "live", "--budget-usd", "0.5", "--out", str(tmp_path / "y")]
    r = await asyncio.to_thread(runner.invoke, app, args)
    assert r.exit_code == 2 and f"at most {LIVE_DEFAULT_MAX_SESSIONS} sessions" in r.output
