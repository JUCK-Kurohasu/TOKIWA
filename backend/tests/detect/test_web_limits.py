"""detect-web: inspection limits must not hide payloads silently (audit #51) and the evasion signal.

Before #51 the request view stopped at the 128th JSON leaf / 16th level / 32nd multipart part / 64th cookie or
header and never looked at JSON keys, so dummy elements in front of a payload (or a payload used as a key) hid it
from every ``web.*`` detector. Items past a limit are now folded into one overflow target; text past
``max_inspect_chars`` is still cut, but the alert says so, and padding in front of a limit raises a low alert.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from urllib.parse import quote_plus as quote

from tokiwa.config import Settings, WebDetectionSettings
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.engine import DetectionEngine
from tokiwa.detect.web_common import (
    BODY,
    INSPECTION_TRUNCATED_TAG,
    JSON_KEYS_PARAM,
    OVERFLOW_PARAM,
    build_view,
    is_padding,
    is_padding_items,
)
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.events import EVENT_FIELD_MAX_CHARS, Event

SQLI = "1' UNION SELECT username,password FROM users--"
JSON_CT = {"content-type": "application/json"}


async def _web_drafts(settings: Settings, ev: Event) -> dict[str, AlertDraft]:
    engine = DetectionEngine(settings)
    ctx = DetectionContext(settings)
    out: dict[str, AlertDraft] = {}
    for det in engine.all_detectors().values():
        if det.id.startswith("web.") and det.accepts(ev):
            for d in await det.process(ev, ctx):
                out[d.rule_id] = d
    return out


async def test_json_dummy_leaves_do_not_hide_payload(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    body = json.dumps({"x": [""] * 128, "q": SQLI})
    drafts = await _web_drafts(settings, make_http_event("/api", method="POST", body=body, headers=JSON_CT))
    sqli = drafts["web.sqli"]
    assert sqli.details["param"] == OVERFLOW_PARAM
    assert sqli.details["inspection_truncated"] == ["json_leaves"]
    assert INSPECTION_TRUNCATED_TAG in sqli.tags
    evasion = drafts["web.inspection_evasion"]
    assert evasion.severity == "low"
    assert evasion.details["indicators"] == ["padding:json_leaves"]


async def test_json_key_is_inspected(settings: Settings, make_http_event: Callable[..., Event]) -> None:
    body = json.dumps({"filter": {SQLI: "1"}})
    drafts = await _web_drafts(settings, make_http_event("/api", method="POST", body=body, headers=JSON_CT))
    assert drafts["web.sqli"].details["param"] == JSON_KEYS_PARAM
    assert "inspection_truncated" not in drafts["web.sqli"].details  # keys are not a truncation
    assert "web.inspection_evasion" not in drafts


async def test_deep_json_and_many_parts_cookies(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    deep: object = SQLI
    for _ in range(20):
        deep = {"a": deep}
    drafts = await _web_drafts(
        settings, make_http_event("/api", method="POST", body=json.dumps(deep), headers=JSON_CT)
    )
    assert drafts["web.sqli"].details["inspection_truncated"] == ["json_depth"]

    parts = "".join(f'--B\r\nContent-Disposition: form-data; name="f{i}"\r\n\r\nv{i}\r\n' for i in range(40))
    body = parts + f'--B\r\nContent-Disposition: form-data; name="q"\r\n\r\n{SQLI}\r\n--B--\r\n'
    ev = make_http_event(
        "/upload", method="POST", body=body, headers={"content-type": "multipart/form-data; boundary=B"}
    )
    drafts = await _web_drafts(settings, ev)
    assert drafts["web.sqli"].details["inspection_truncated"] == ["multipart_parts"]
    assert "web.inspection_evasion" not in drafts  # 40 distinct parts are not padding

    cookie = "; ".join(f"c{i}=v{i}" for i in range(80)) + "; last=" + SQLI.replace(";", "%3B")
    drafts = await _web_drafts(settings, make_http_event("/", headers={"cookie": cookie}))
    assert drafts["web.sqli"].details["inspection_truncated"] == ["cookies"]


async def test_limits_are_configurable(make_http_event: Callable[..., Event]) -> None:
    cfg = WebDetectionSettings(max_json_leaves=2)
    body = json.dumps({"a": "1", "b": "2", "c": "3", "d": "4"})
    view = build_view(make_http_event("/", method="POST", body=body, headers=JSON_CT), 8192, cfg)
    assert view is not None
    targets = [(t.param, t.value) for t in view.targets if t.location == BODY]
    assert targets == [
        ("a", "1"),
        ("b", "2"),
        (OVERFLOW_PARAM, "3\x004"),
        (JSON_KEYS_PARAM, "a\x00b\x00c\x00d"),
    ]
    assert view.truncated == ("json_leaves",)


async def test_padding_in_the_middle_of_a_long_field_raises_low_alert(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    """The payload sits between two stretches of padding, beyond head + tail on both sides: not inspected, flagged."""
    body = json.dumps({"q": "A" * 13_000 + " " + SQLI + " " + "B" * 5000})
    drafts = await _web_drafts(settings, make_http_event("/api", method="POST", body=body, headers=JSON_CT))
    assert set(drafts) == {"web.inspection_evasion"}  # the payload itself is in the omitted middle
    assert drafts["web.inspection_evasion"].details["indicators"] == ["padding:body"]
    assert drafts["web.inspection_evasion"].details["inspection_truncated"] == ["body_chars"]


async def test_large_benign_bodies_stay_quiet(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    records = json.dumps({"items": [{"name": f"item {i}", "sku": f"S{i:04d}"} for i in range(150)]})
    upload = (
        '--B\r\nContent-Disposition: form-data; name="f"; filename="a.bin"\r\n\r\n'
        + "\x00" * 9000
        + "\r\n--B--\r\n"
    )
    text = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 200
    for ev in (
        make_http_event("/api/bulk", method="POST", body=records, headers=JSON_CT),
        make_http_event(
            "/upload", method="POST", body=upload, headers={"content-type": "multipart/form-data; boundary=B"}
        ),
        make_http_event("/notes", method="POST", body=text, headers={"content-type": "text/plain"}),
    ):
        assert await _web_drafts(settings, ev) == {}


def test_padding_heuristics() -> None:
    assert is_padding("A" * 2000)
    assert is_padding("A" * 1900 + "B" * 100)
    assert not is_padding("A" * 1000 + "B" * 1000)
    assert not is_padding("\x00" * 5000)  # binary upload decoded with replacement
    assert not is_padding("A" * 100)  # too short to matter
    assert is_padding_items([""] * 128)
    assert is_padding_items(["x"] * 30 + ["y"])
    assert not is_padding_items([f"v{i}" for i in range(40)])
    assert not is_padding_items([""] * 5)


# --- #212: head + tail instead of head only -------------------------------------------------------------------

PROSE = "The quick brown fox jumps over the lazy dog while the committee reviews the quarterly report. "


def _prose(n: int) -> str:
    return (PROSE * (n // len(PROSE) + 1))[:n]


def _events(make_http_event: Callable[..., Event], text: str) -> dict[str, Event]:
    """The same ``text`` as a query parameter, a form body, a JSON string and a header value."""
    return {
        "query": make_http_event("/s", query=f"q={quote(text)}"),
        "form": make_http_event(
            "/s",
            method="POST",
            body=f"q={quote(text)}",
            headers={"content-type": "application/x-www-form-urlencoded"},
        ),
        "json": make_http_event("/s", method="POST", body=json.dumps({"q": text}), headers=JSON_CT),
        "header": make_http_event("/s", headers={"x-note": text}),
    }


async def test_prose_in_front_no_longer_pushes_the_payload_out_of_view(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    """#212: not padding but ordinary text (so no evasion indicator) used to hide anything past 8192 characters."""
    for size in (9000, 20_000, 60_000):
        for where, ev in _events(make_http_event, _prose(size) + " " + SQLI).items():
            drafts = await _web_drafts(settings, ev)
            assert "web.sqli" in drafts, (where, size)
            assert "web.inspection_evasion" not in drafts, (where, size)  # prose is not padding

    # The default would let the old head-only window through: pin that the tail setting is what catches it.
    head_only = settings.model_copy(deep=True)
    head_only.detection.web.inspect_tail_chars = 0
    for where, ev in _events(make_http_event, _prose(20_000) + " " + SQLI).items():
        assert "web.sqli" not in await _web_drafts(head_only, ev), where


async def test_padding_in_front_is_still_flagged_and_now_detected(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    drafts = await _web_drafts(settings, make_http_event("/s", query="q=" + "A" * 20_000 + quote(" " + SQLI)))
    assert "web.sqli" in drafts
    assert drafts["web.inspection_evasion"].details["indicators"] == ["padding:query"]
    assert "chars:query" in drafts["web.sqli"].details["inspection_truncated"]


async def test_text_up_to_head_plus_tail_is_inspected_whole(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    cfg = settings.detection.web
    limit = cfg.max_inspect_chars + cfg.inspect_tail_chars
    # The payload straddles the head boundary: still one piece, so it matches.
    text = _prose(cfg.max_inspect_chars - 10) + SQLI + _prose(limit - cfg.max_inspect_chars - len(SQLI) + 10)
    assert len(text) == limit
    drafts = await _web_drafts(settings, make_http_event("/s", headers={"x-note": text}))
    assert "web.sqli" in drafts
    assert "inspection_truncated" not in drafts["web.sqli"].details
    # One character more and the middle is left out (and recorded).
    view = build_view(make_http_event("/s", headers={"x-note": text + "x"}), cfg.max_inspect_chars, cfg)
    assert view is not None
    assert view.truncated == ("chars:header_custom",)


async def test_payload_in_the_omitted_middle_is_still_not_inspected(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    """Residual risk of head + tail (documented in docs/detection/web.md section 1.2).

    A payload with more than ``inspect_tail_chars`` characters after it and more than ``max_inspect_chars`` before
    it is in the part nobody reads - also when it is a parameter of its own, because query and body are cut as a
    whole before they are split into parameters. The Gate's ``gate:hidden_signals`` label (up to 64 KiB past its
    capture) and ``inspection_truncated`` on whatever else fires are the only traces; padding in the middle is
    flagged (``test_padding_in_the_middle_of_a_long_field_raises_low_alert``), prose is not. If this test fails
    because the payload is now found, the residual risk shrank: update the document, not the test.
    """
    sandwiched = _prose(20_000) + " " + SQLI + " " + _prose(20_000)
    for where, ev in _events(make_http_event, sandwiched).items():
        assert "web.sqli" not in await _web_drafts(settings, ev), where
    own_param = make_http_event(
        "/s", query=f"a={quote(_prose(20_000))}&q={quote(SQLI)}&z={quote(_prose(20_000))}"
    )
    assert "web.sqli" not in await _web_drafts(settings, own_param)
    view = build_view(own_param, settings.detection.web.max_inspect_chars, settings.detection.web)
    assert view is not None
    assert view.truncated == ("chars:query",)


async def test_tail_of_a_form_body_is_split_into_parameters(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    body = f"pad={quote(_prose(20_000))}&other=1&q={quote(SQLI)}"
    ev = make_http_event(
        "/s", method="POST", body=body, headers={"content-type": "application/x-www-form-urlencoded"}
    )
    drafts = await _web_drafts(settings, ev)
    assert drafts["web.sqli"].details["param"] == "q"
    assert "body_chars" in drafts["web.sqli"].details["inspection_truncated"]


async def test_head_and_tail_are_never_joined(make_http_event: Callable[..., Event]) -> None:
    """A joiner would be read by some signature (a NUL is ``traversal.null_byte``): the two ends are separate targets."""
    cfg = WebDetectionSettings(max_inspect_chars=100, inspect_tail_chars=50)
    view = build_view(make_http_event("/s", headers={"x-note": "a" * 100 + "m" * 500 + "z" * 50}), 100, cfg)
    assert view is not None
    notes = [(t.param, t.raw) for t in view.targets if t.param and t.param.startswith("x-note")]
    assert notes == [("x-note", "a" * 100), ("x-note(tail)", "z" * 50)]
    assert all("\x00" not in t.raw for t in view.targets)


def test_default_window_fits_the_event_field_cap() -> None:
    cfg = WebDetectionSettings()
    assert cfg.max_inspect_chars + cfg.inspect_tail_chars <= EVENT_FIELD_MAX_CHARS
