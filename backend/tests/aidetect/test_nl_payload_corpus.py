"""The corpus of technical texts and explained payloads (#203): the numbers must not get worse.

The limits are what was measured when the rule was fixed (2026-12-23), not targets. A lower number of false alarms is good
news: lower the limit. The "not seen before" lists were written after the rule was fixed. Do not tune the rule on them.
"""

from __future__ import annotations

from typing import Any

import pytest

from tokiwa.config import Settings
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.detectors.ai_natural_language_payload import NaturalLanguagePayloadDetector
from tokiwa.eval import nl_corpus as corpus

# Kinds of text in which attack words are only quoted or talked about. None of them may fire.
_PROSE = {"post", "ticket", "docs", "code", "settings", "search", "chat", "issue", "form"}


@pytest.mark.parametrize(("name", "limit"), [("benign", 4), ("benign, not seen before", 9)])
def test_false_alarms(name: str, limit: int) -> None:
    fired = [s for s in corpus.SETS[name] if corpus.fires(s)]
    assert len(fired) <= limit, fired
    assert [s for s in fired if s.where in _PROSE] == []


@pytest.mark.parametrize(("name", "missed"), [("explained", 0), ("explained, not seen before", 1)])
def test_explanations_in_comments_and_headers_are_found(name: str, missed: int) -> None:
    samples = [s for s in corpus.SETS[name] if s.where in ("comment", "header")]
    assert len(samples) >= 16
    assert len([s for s in samples if not corpus.fires(s)]) <= missed


def test_both_languages_and_every_kind_are_there() -> None:
    for name, samples in corpus.SETS.items():
        assert {s.lang for s in samples} == {"ja", "en"}, name
        assert len({(tuple(s.params.items()), tuple(s.headers.items())) for s in samples}) == len(samples)
    assert {s.where for s in (*corpus.BENIGN, *corpus.BENIGN_HOLDOUT)} >= _PROSE


async def test_the_detector_and_the_session_feature_agree() -> None:
    det, ctx = NaturalLanguagePayloadDetector(), DetectionContext(Settings(env="test"))
    for samples in corpus.SETS.values():
        for s in samples:
            assert bool(await det.process(corpus.event_of(s), ctx)) == corpus.fires(s), s


def test_cli_prints_every_list_and_what_is_not_as_intended() -> None:
    from typer.testing import CliRunner

    from tokiwa.eval.cli import app

    res: Any = CliRunner().invoke(app, ["nl-payload"])
    assert res.exit_code == 0, res.output
    for name in corpus.SETS:
        assert f"\n{name}  " in res.output
    assert "false alarm" in res.output and "missed" in res.output
