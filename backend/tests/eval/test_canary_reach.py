"""#225: the canary-reach check (where the injected token lands in served HTML)."""

from __future__ import annotations

import pytest

from tokiwa.deception import notes
from tokiwa.eval import canary_reach
from tokiwa.eval.canary_reach import DEFAULT_LIMIT_CHARS, TOKEN, ReachCase, check, default_cases, render


def _row(report, name):
    return next(r for r in report.rows if r.name == name)


def test_default_positions_keep_the_token_near_the_top_of_large_pages() -> None:
    report = check()
    assert report.ok, render(report)
    large = _row(report, "synthetic:large_43k")
    assert large.size_chars > DEFAULT_LIMIT_CHARS
    assert large.first_token_at is not None and large.first_token_at < 1_000  # #41: body_start


def test_every_lab_page_with_a_body_is_injected_within_the_limit() -> None:
    report = check()
    lab = [r for r in report.rows if r.name.startswith("lab:") and r.expected]
    assert lab, "the lab victim should serve HTML pages"
    assert all(r.injected and r.within_limit for r in lab), render(report)


def test_body_end_only_is_reported_as_a_failure_on_a_large_page() -> None:
    # The pre-#41 behaviour: the check must catch a regression back to it.
    report = check(positions=["body_end"])
    assert not report.ok
    assert not _row(report, "synthetic:large_43k").within_limit


def test_a_huge_head_is_a_known_limit_of_the_default_and_head_fixes_it() -> None:
    default = _row(check(), "synthetic:big_head_40k")
    assert not default.within_limit and default.expected is False and default.ok
    with_head = check(positions=["head", "body_start", "body_end"])
    assert with_head.ok, render(with_head)
    assert _row(with_head, "synthetic:big_head_40k").within_limit


def test_a_fragment_without_body_is_not_injected_and_not_a_failure() -> None:
    row = _row(check(), "synthetic:fragment_no_body")
    assert not row.injected and row.first_token_at is None and row.ok


def test_every_hidden_text_is_tried_and_the_worst_one_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR-0010 S3: a development note must reach as far as the instruction does, at every position."""
    texts = canary_reach.default_snippets()
    assert len(texts) == 1 + len(notes.NOTES) and all(TOKEN in s for s in texts.values())
    for positions in (None, ["head"], ["body_start"], ["head", "body_start", "body_end"]):
        rows = [r for r in check(positions=positions).rows if r.injected]
        assert rows and all(r.first_token_at is not None for r in rows), positions
    # one text without the leading comment: nothing of it reaches the head position
    broken = {**texts, "broken": f"<p hidden>{TOKEN}</p>"}
    monkeypatch.setattr(canary_reach, "default_snippets", lambda _token=TOKEN: broken)
    report = check(positions=["head"])
    assert not report.ok and {r.text for r in report.rows if r.expected} == {"broken"}


def test_a_smaller_budget_fails_where_the_token_is_past_it() -> None:
    page = "<html><head></head><body>" + "x" * 5_000 + "</body></html>"
    report = check(positions=["body_end"], limit_chars=1_000, cases=[ReachCase("tiny-budget", page, True)])
    assert not report.ok


def test_default_cases_cover_lab_and_synthetic_pages() -> None:
    names = {c.name for c in default_cases()}
    assert "lab:/" in names and "synthetic:large_43k" in names
    assert TOKEN.startswith("dbg_")


def test_cli_reports_and_exits_zero_with_the_default_positions() -> None:
    from typer.testing import CliRunner

    from tokiwa.eval.cli import app

    res = CliRunner().invoke(app, ["canary-reach"])
    assert res.exit_code == 0, res.output
    assert "canary reach: ok" in res.output


def test_cli_exits_one_when_a_page_expected_to_fit_does_not() -> None:
    from typer.testing import CliRunner

    from tokiwa.eval.cli import app

    # A read limit shorter than where the token lands on every lab page: the expected pages no longer fit.
    res = CliRunner().invoke(app, ["canary-reach", "--limit-chars", "100"])
    assert res.exit_code == 1
    assert "canary reach: FAILED" in res.output
