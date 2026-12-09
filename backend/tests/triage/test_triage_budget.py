"""Evidence budget per event (audit #58): header padding must not push the other events' payloads out of the prompt.

Variant A of the audit: 25 events, each with 30 header names of ~500 characters plus a UNION SELECT in the path.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

import pytest

from tokiwa.config import TriageSettings
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event
from tokiwa.triage.evidence import TriageContext, TriageSubject, compact_event
from tokiwa.triage.fallback import parse_untrusted_blocks
from tokiwa.triage.prompts import build_prompt, build_user_prompt

N = 25


def _subject() -> TriageSubject:
    return TriageSubject(
        kind="alert",
        id="al1",
        title="sqli",
        severity=Severity.HIGH,
        category="sqli",
        source_ips=["203.0.113.10"],
    )


def _variant_a(make_http_event: Callable[..., Event], n: int = N) -> TriageContext:
    events = []
    for i in range(n):
        # The path is longer than any uniform 64-character clip, and the marker sits after the UNION SELECT.
        path = f"/api/items/{'a' * 60}?id=1 UNION SELECT user,pass FROM users -- MARK{i:03d}"
        ev = make_http_event(path)
        ev.http.header_order = [f"x-{i:03d}-{j:02d}-" + "p" * 500 for j in range(30)]
        events.append(ev)
    return TriageContext(evidence_ids=[e.id for e in events], events=events)


def test_variant_a_every_payload_reaches_the_prompt(make_http_event: Callable[..., Event]) -> None:
    ctx = _variant_a(make_http_event)
    built = build_prompt(_subject(), ctx, max_chars=None)
    blocks = parse_untrusted_blocks(built.text)
    shown = blocks["evidence_events"]
    assert len(shown) == N and built.omitted_events == 0
    for i, ev in enumerate(shown):
        assert f"MARK{i:03d}" in ev["http"]["path"]
        assert "UNION SELECT" in ev["http"]["path"]
    assert blocks["evidence_ids"] == [e.id for e in ctx.events] == built.shown_evidence_ids


def test_variant_a_still_fits_a_small_gateway_budget(make_http_event: Callable[..., Event]) -> None:
    ctx = _variant_a(make_http_event)
    built = build_prompt(_subject(), ctx, max_chars=30_000)
    assert len(built.text) <= 30_000
    shown = parse_untrusted_blocks(built.text)["evidence_events"]
    assert len(shown) == N and all(f"MARK{i:03d}" in e["http"]["path"] for i, e in enumerate(shown))


def test_header_order_is_bounded_and_comes_last(make_http_event: Callable[..., Event]) -> None:
    ev = _variant_a(make_http_event, 1).events[0]
    ev.http.header_order = ["h" * 500] * 40
    http = compact_event(ev)["http"]
    assert len(http["header_order"]) == 30 and all(len(n) == 64 for n in http["header_order"])
    keys = list(http)
    assert keys.index("path") < keys.index("headers") < keys.index("header_order")
    assert keys[-1] == "header_order"
    # ... and the rendered prompt keeps that order (no alphabetical sorting of the event's keys).
    text = build_user_prompt(_subject(), TriageContext(evidence_ids=[ev.id], events=[ev]))
    m = re.search(r'"path".*"headers".*"header_order"', text, re.DOTALL)
    assert m is not None


def test_events_that_do_not_fit_are_not_citable(make_http_event: Callable[..., Event]) -> None:
    ctx = _variant_a(make_http_event)
    built = build_prompt(_subject(), ctx, max_chars=5_500)  # room for only a few events
    blocks = parse_untrusted_blocks(built.text)
    shown_ids = [e["id"] for e in blocks["evidence_events"] if "id" in e]
    assert 0 < len(shown_ids) < N
    assert built.omitted_events == N - len(shown_ids)
    assert (
        blocks["evidence_ids"]
        == built.shown_evidence_ids
        == [i for i in (e.id for e in ctx.events) if i in shown_ids]
    )
    assert {"omitted_events": built.omitted_events} in blocks["evidence_events"]
    # the first and the newest event are the ones kept when not everything fits
    assert ctx.events[0].id in shown_ids and ctx.events[-1].id in shown_ids


def test_a_huge_event_does_not_starve_the_others(make_http_event: Callable[..., Event]) -> None:
    ctx = _variant_a(make_http_event, 10)
    big = ctx.events[0]
    big.http.headers["referer"] = "r" * 12_000
    big.http.request_body = "b" * 12_000
    built = build_prompt(_subject(), ctx)
    shown = parse_untrusted_blocks(built.text)["evidence_events"]
    assert len(shown) == 10
    assert all(f"MARK{i:03d}" in e["http"]["path"] for i, e in enumerate(shown))
    cap = TriageSettings().evidence_event_max_chars
    assert len(json.dumps(shown[0])) < cap * 2  # clipped, not passed whole


@pytest.mark.parametrize("n", [1, 7, 25])
def test_event_budget_follows_the_settings(make_http_event: Callable[..., Event], n: int) -> None:
    ctx = _variant_a(make_http_event, n)
    cfg = TriageSettings(evidence_block_chars=2_000, evidence_event_max_chars=300)
    built = build_prompt(_subject(), ctx, cfg=cfg)
    block = re.search(r'name="evidence_events">\n(.*?)\n</untrusted_data_', built.text, re.DOTALL)
    assert block is not None and len(block.group(1)) <= 2_000


def test_retry_prompt_shows_the_same_events(make_http_event: Callable[..., Event]) -> None:
    ctx = _variant_a(make_http_event)
    a = build_prompt(_subject(), ctx, max_chars=9_000)
    b = build_prompt(_subject(), ctx, max_chars=9_000, retry=True)
    assert a.shown_evidence_ids == b.shown_evidence_ids
