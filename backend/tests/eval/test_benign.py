"""ADR-0012 S1: the benign regression set (tokiwa.eval.benign) and its check."""

from __future__ import annotations

from pathlib import Path

import pytest

from tokiwa.eval import benign, benign_corpus
from tokiwa.eval.benign import BenignRun, Proposal


def _run(proposals: list[Proposal], *, hits: int = 5, alerts: list[dict] | None = None) -> BenignRun:
    return BenignRun(
        events=1, alerts=alerts or [], proposals=proposals, scan_ip="10.20.0.70", allowlist_hits=hits
    )


def _p(action: str, scenario: str) -> Proposal:
    return Proposal(action, "198.51.100.1", "proposed", "rule", scenario)


def test_check_flags_any_block_ip_outside_the_known_gaps() -> None:
    problems = benign.check(_run([_p("block_ip", "spa_browser")]))
    assert any("block proposal for benign traffic" in p for p in problems)


def test_check_tolerates_only_the_listed_known_gap_count() -> None:
    assert benign.check(_run([_p("block_ip", "text_user")])) == []
    assert benign.check(_run([_p("block_ip", "text_user"), _p("block_ip", "text_user")])) != []
    assert benign.check(_run([_p("block_ip", "text_user")]), strict=True) != []


def test_check_caps_the_total_number_of_proposals() -> None:
    many = [_p("rate_limit", "text_user")] * (benign.BASELINE_MAX_PROPOSALS + 1)
    assert any("exceed the baseline" in p for p in benign.check(_run(many)))


def test_check_requires_the_allowlist_to_have_been_used() -> None:
    assert any("never hit" in p for p in benign.check(_run([], hits=0)))
    loud = [{"source_ip": "10.20.0.70", "severity": "high"}]
    assert any("did not cover" in p for p in benign.check(_run([], alerts=loud)))


def test_check_refuses_an_incident_attributed_to_an_ai_agent() -> None:
    run = _run([])
    assert benign.check(run) == []
    run.ai_incidents = ["text_user"]
    assert benign.check(run) == ["incident(s) of benign traffic attributed to an AI agent: text_user"]


def test_corpus_is_deterministic_and_has_one_scan_source() -> None:
    a = benign_corpus.build(1)
    scen_a = dict(benign_corpus.SCEN)
    b = benign_corpus.build(1)
    assert [e.http.path for e in a if e.http] == [e.http.path for e in b if e.http]
    assert scen_a == benign_corpus.SCEN
    assert sum(1 for n in scen_a.values() if n == benign.SCAN_SCENARIO) == 1
    assert len(a) == 6855


async def test_the_benign_corpus_passes_the_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_LLM__PROVIDER", "mock")
    run = await benign.run_benign(tmp_path / "work")
    assert benign.check(run) == [], benign.summary(run)
    assert not [p for p in run.proposals if p.action_type == "block_ip" and p.scenario != "text_user"]
