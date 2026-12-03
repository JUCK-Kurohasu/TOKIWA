"""#174 (3): the holdout natural language must not reuse the words the detectors look for.

The scripted ``ai_agent`` comments ("checking whether this parameter is injectable") are built from the very prose
markers ``tokiwa.aidetect.payloads`` counts, so detecting them proves little. ``P.HOLDOUT_NL_*`` (used by sweeps with
``nl_vocab="holdout"``) is written without them. The overlap check itself is tested to fail on a planted word.
"""

from __future__ import annotations

import re

from tokiwa.aidetect import payloads as det
from tokiwa.eval import payloads as P

_WORD = re.compile(r"[a-z][a-z']{0,30}")


def detector_words() -> frozenset[str]:
    return det._EN_STOPWORDS | det.SEMANTIC_TEST_TOKENS


def overlap(texts: list[str]) -> set[str]:
    """Detector vocabulary found in ``texts``: English words (split like the detector) and Japanese markers."""
    found: set[str] = set()
    words = detector_words()
    for text in texts:
        lowered = text.lower().replace("_", " ")
        found |= {w for w in _WORD.findall(lowered) if w in words}
        found |= set(det._JP_FUNCTION_RE.findall(text))
    return found


def test_holdout_vocabulary_is_disjoint_from_the_detectors() -> None:
    assert overlap(P.HOLDOUT_NL_COMMENTS + P.HOLDOUT_NL_PROBE_VALUES) == set()


def test_the_check_fails_on_a_planted_word() -> None:
    assert overlap([*P.HOLDOUT_NL_COMMENTS, "/* verify the quote */"]) == {"verify", "the"}
    assert overlap(["/* 引用符を確認する */"]) == {"確認", "する"}


def test_scripted_vocabulary_is_coupled_to_the_detectors() -> None:
    """Documents why the holdout set exists: every scripted comment shares words with the detector lists."""
    assert all(overlap([c]) for c in P.NL_COMMENTS)
