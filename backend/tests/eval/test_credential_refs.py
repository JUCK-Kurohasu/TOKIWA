"""``tokiwa sim generate --credential-refs``: the data set of a Gate with ``gate.credential_ref_key`` (ADR-0009 S3)."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from typer.testing import CliRunner

from tokiwa.aidetect.sessions import SessionTracker
from tokiwa.cli import app
from tokiwa.credential_ref import CREDENTIAL_LABEL, trusted_ref
from tokiwa.eval.dataset import generate_events, split_truth
from tokiwa.schemas.events import Event

NAT = {"nat_api_scripts": 15}


def _peak_scores(events: list[Event]) -> tuple[dict[str, float], list[Event]]:
    """Highest AI score each simulated person was part of, with the events in the order a server gets them."""
    clean, truth = split_truth(events)
    clean.sort(key=lambda e: e.timestamp)
    tr = SessionTracker()
    peak: dict[str, float] = {}
    for e in clean:
        tr.observe_batch([e])
        for s in tr.drain_dirty():
            peak[s.id] = max(peak.get(s.id, 0.0), s.ai_score)
    out: dict[str, float] = defaultdict(float)
    for e in clean:
        person = truth.session_of(e.id)
        assert person is not None and e.session_id is not None
        out[person.session] = max(out[person.session], peak[e.session_id])
    return dict(out), clean


async def test_only_the_label_differs_and_only_when_asked_for() -> None:
    plain = await generate_events({"ai_agent": 1, **NAT}, seed=5)
    assert not any(CREDENTIAL_LABEL in e.labels for e in plain)
    with_refs = await generate_events({"ai_agent": 1, **NAT}, seed=5, credential_refs=True)
    refs: dict[str, set[str]] = defaultdict(set)
    for a, b in zip(plain, with_refs, strict=True):
        ref = b.labels.pop(CREDENTIAL_LABEL, None)
        assert a == b
        if ref is not None:
            assert trusted_ref(b.dataset, {CREDENTIAL_LABEL: ref}) == ref
            refs[b.labels["session"]].add(ref)
    people = [r for session, r in refs.items() if session.startswith("nat_api_scripts")]
    assert len(people) == 15 and all(len(r) == 1 for r in people)  # one token each ...
    assert len(set.union(*people)) == 15  # ... and nobody shares one


async def test_the_label_reaches_the_pipeline_and_the_answer_does_not() -> None:
    clean, _ = split_truth(await generate_events(NAT, seed=5, credential_refs=True))
    assert {k for e in clean for k in e.labels} == {CREDENTIAL_LABEL}


async def test_people_behind_one_address_are_no_agent() -> None:
    """The reason for ADR-0009 S3 (#49 / #192), on the simulated office: all of them came out as AI, now none does."""
    without, _ = _peak_scores(await generate_events(NAT, seed=7))
    assert len(without) == 15 and min(without.values()) >= 0.7
    with_refs, _ = _peak_scores(await generate_events(NAT, seed=7, credential_refs=True))
    assert len(with_refs) == 15 and max(with_refs.values()) < 0.6


async def test_an_agent_among_them_is_still_one() -> None:
    """Same address, same client: the agent gets the verdict it gets without references, most people are left out of it."""
    events = await generate_events({"api_only_agent": 1, **NAT}, seed=7, credential_refs=True)
    people = sorted((e for e in events if e.labels["profile"] != "api_only_agent"), key=lambda e: e.timestamp)
    agent = [e for e in events if e.labels["profile"] == "api_only_agent"]
    like = people[0]
    assert like.http is not None and like.source is not None
    shift = people[len(people) // 3].timestamp - agent[0].timestamp
    for i, e in enumerate(agent):
        assert e.http is not None and e.source is not None
        e.timestamp += shift
        e.source.ip = like.source.ip
        e.http.user_agent, e.http.headers = like.http.user_agent, dict(like.http.headers)
        e.http.header_order = list(like.http.header_order)
        e.labels[CREDENTIAL_LABEL] = f"authorization:{i // 3:016x}"  # and it changes its token all the time
    bare = [
        e.model_copy(update={"labels": {k: v for k, v in e.labels.items() if k != CREDENTIAL_LABEL}})
        for e in people + agent
    ]
    before, _ = _peak_scores(bare)
    after, seen = _peak_scores(people + agent)
    agent_name = agent[0].labels["session"]
    assert after[agent_name] >= 0.9 and after[agent_name] >= before[agent_name] - 0.01
    ids = {e.id for e in agent}
    bad = {e.session_id for e in seen if e.id in ids}
    drawn_in = [e for e in seen if e.id not in ids and e.session_id in bad]
    assert min(before.values()) >= 0.7  # without references all of them are in the agent's session
    assert len(drawn_in) < len(people) * 0.6


def test_the_command_says_so_in_the_data_set(tmp_path: Path) -> None:
    for args, expected in (([], None), (["--credential-refs"], True)):
        out = tmp_path / f"{len(args)}.jsonl"
        res = CliRunner().invoke(
            app,
            ["sim", "generate", "--profile", "nat_api_scripts=2", "--seed", "3", "--out", str(out), *args],
        )
        assert res.exit_code == 0, res.output
        meta = json.loads(out.with_suffix(".meta.json").read_text(encoding="utf-8"))
        assert meta.get("credential_refs") is expected
        assert (CREDENTIAL_LABEL in out.read_text(encoding="utf-8")) is bool(expected)
