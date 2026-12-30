"""How much header text one event is made from (``capture.MAX_RECORDED_HEADER_CHARS``), and what a limit may not do.

A value is masked as a whole before it is cut (audit #185): half a secret does not look like a secret. So a value that does
not fit is left out whole, and what was left out still says which attack shapes were in it.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from gate_helpers import CLIENT_IP, FakeServer, GateFactory, Upstream, asgi_call, events_of, http_scope

from tokiwa import payload_shapes
from tokiwa.config import GateSettings, Settings
from tokiwa.credential_ref import MAX_CREDENTIAL_CHARS, CredentialRefs
from tokiwa.gate import capture
from tokiwa.gate.capture import EventBuilder, Exchange, capture_headers, omit_longest
from tokiwa.gate.httpserver import MAX_REFUSED_HEADER_LINES
from tokiwa.llm.redact import ALL_PATTERNS, redact_text
from tokiwa.schemas.events import HttpInfo
from tokiwa.schemas.response import DecoyRoute

type Lines = list[tuple[bytes, bytes]]

# One value per pattern of the masking: (text around the secret, the secret itself). "{}" is where the secret goes.
SECRETS: dict[str, tuple[str, str]] = {
    "private_key": (
        "-----BEGIN PRIVATE KEY-----{}-----END PRIVATE KEY-----",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
    ),
    "jwt": ("{}", ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTYifQ", "dBjftJeZ4CVPmB92K27u"])),
    "anthropic_key": ("{}", "sk-ant-PLANTEDq7Zx9Lm2Vb4Nc8"),
    "openai_key": ("{}", "sk-proj-PLANTEDq7Zx9Lm2Vb4Nc8Rt6"),
    "aws_access_key": ("{}", "AKIA" + "Q7ZX9LM2VB4NC8RT"),
    "github_token": ("{}", "ghp_PLANTEDq7Zx9Lm2Vb4Nc8Rt6"),
    "tokiwa_token": ("{}", "tkw_PLANTEDq7Zx9Lm2Vb4Nc8Rt6"),
    "slack_token": ("{}", "xoxb-PLANTEDq7Zx9Lm2Vb4"),
    "google_api_key": ("{}", "AIza" + "Q7Zx9Lm2Vb4Nc8Rt6Ty1Uw3Ps5Df0GhJkLm"),
    "bearer": ("Bearer {}", "PLANTEDq7Zx9Lm2Vb4Nc8Rt6"),
    "basic_auth": ("Basic {}", "UExBTlRFRHE3Wng5TG0yVmI0"),
    "secret_param": ('"password": "{}"', "correct horse battery staple"),
    "url_credentials": ("https://{}@db.example/", "admin:q7;Zx9,Lm2Vb4"),
    "email": ("{}", "taro.yamada.planted@corp.example.jp"),
    "card": ("{}", "4539 1488 0343 6467"),
    "card_dot": ("{}", "4539.1488.0343.6467"),
    "card_groups": ("10:30 {} 2", "4539 1488 0343 6467"),
    "phone_jp": ("{}", "090-2847-5613"),
    "phone_81": ("tel={}", "%2B81+90-2847-5613"),
    "my_number": ("{}", "2847 5613 9076"),
    "ipv4": ("{}", "198.51.147.236"),
}
MIN_PIECE = 5  # shorter ones also occur by chance, in "[REDACTED:...]" or the number of a marker


def _builder(settings: Settings, **kw: Any) -> EventBuilder:
    redaction = settings.llm.redaction.model_copy(update={"mask_ips": True})
    return EventBuilder(sensor_id="g", capture_body_bytes=64, redaction=redaction, **kw)


def _http(builder: EventBuilder, raw: Lines) -> tuple[HttpInfo, Exchange]:
    ex = Exchange("GET", "https", "/", "", raw, "203.0.113.9", 40000)
    ex.status = 200
    http = builder.build(ex)[0].http
    assert http is not None
    return http, ex


def _pieces(secret: str) -> set[str]:
    return {secret[i : i + MIN_PIECE] for i in range(len(secret) - MIN_PIECE + 1)}


def _text(http: HttpInfo, ex: Exchange) -> str:
    return "\n".join([*http.headers.values(), http.content_type or "", json.dumps(ex.labels)])


def _my_number() -> str:
    from tokiwa.llm.redact import my_number_ok

    return next(f"2847 5613 907{d}" for d in range(10) if my_number_ok(f"28475613907{d}"))


@pytest.fixture(params=sorted({tag for tag, _ in ALL_PATTERNS}))
def planted(request: pytest.FixtureRequest) -> tuple[str, str]:
    """``(value with the secret, secret)``. A new pattern without a sample fails here on purpose."""
    around, secret = SECRETS[request.param]
    if request.param == "my_number":
        secret = _my_number()
    return around.format(secret), secret


@pytest.mark.parametrize("name", [b"x-note", b"content-type"])
def test_no_part_of_a_secret_across_the_recording_limit(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, planted: tuple[str, str], name: bytes
) -> None:
    value, secret = planted
    masked = redact_text("z " + value, _builder(settings).field_redaction) or ""
    assert not any(p in masked for p in _pieces(secret)), "the sample is not masked at all"
    budget = 300
    monkeypatch.setattr(capture, "MAX_RECORDED_HEADER_CHARS", budget)
    monkeypatch.setattr(capture, "MAX_CONTENT_TYPE_CHARS", 100)
    builder = _builder(settings, capture_field_chars=120, capture_tail_chars=40)
    left_out = 0
    # The secret starts in front of the limit and ends behind it, at every possible place; more text follows.
    for start in range(budget - len(value) - 3, budget + 3):
        raw = [
            (b"host", b"h"),
            (name, b"z " * (start // 2) + b" " * (start % 2) + value.encode() + b" z" * 90),
        ]
        http, ex = _http(builder, raw)
        shown = _text(http, ex)
        assert not any(p in shown for p in _pieces(secret)), (start, shown)
        left_out += "...[truncated" in http.headers[name.decode()]
        assert http.headers["host"] == "h"
    assert left_out > len(secret)


def test_no_part_of_a_secret_across_joined_lines(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, planted: tuple[str, str]
) -> None:
    """Repeats of one header are joined up to a size: the line that does not fit is left out, not cut."""
    value, secret = planted
    size = 200
    monkeypatch.setattr(capture, "MAX_JOINED_HEADER_CHARS", size)
    builder = _builder(settings)
    for first in range(size - len(value) - 5, size + 3):
        raw = [(b"x-note", (b"z " * size)[:first]), (b"x-note", value.encode()), (b"x-note", b"end")]
        http, ex = _http(builder, raw)
        assert not any(p in _text(http, ex) for p in _pieces(secret)), first


def test_the_longest_values_go_first() -> None:
    headers = {"a": "x" * 500, "b": "y" * 10, "c": "z" * 300, "d": "w" * 90}
    assert omit_longest(headers, 400) == {"a": 500}
    assert headers == {"a": "...[truncated 500 chars]", "b": "y" * 10, "c": "z" * 300, "d": "w" * 90}
    small = {"a": "x" * 200, "b": "y" * 200}
    assert omit_longest(small, 400) == {} and small["a"] == "x" * 200


def test_a_big_header_does_not_push_out_the_others(settings: Settings) -> None:
    big = b"q" * (capture.MAX_RECORDED_HEADER_CHARS + 1)
    raw = [
        (b"x-big", big),
        (b"cookie", big),
        (b"user-agent", b"sqlmap/1.8"),
        (b"x-api-version", b"${jndi:ldap://x/a}"),
    ]
    http, ex = _http(_builder(settings), raw)
    assert http.user_agent == "sqlmap/1.8" and http.headers["x-api-version"] == "${jndi:ldap://x/a}"
    assert http.headers["x-big"] == f"...[truncated {len(big)} chars]"
    assert http.headers["cookie"] == "[REDACTED:cookie]"
    assert "gate:truncated" in ex.tags and f"header:x-big:{len(big)}" in ex.labels["gate.truncated"]


@pytest.mark.parametrize("before", [0, 100_000])
def test_attack_shape_at_the_end_of_a_left_out_value_is_labelled(settings: Settings, before: int) -> None:
    raw = [(b"x-big", b"q" * before + b" 1' OR 1=1--" + b"q" * (0 if before else 100_000))]
    http, ex = _http(_builder(settings), raw)
    assert "1=1" not in http.headers["x-big"]
    assert ("sqli", "header:x-big") in payload_shapes.parse_label(
        ex.labels[payload_shapes.HIDDEN_SIGNALS_LABEL]
    )
    assert "gate:hidden_scan_limit" in ex.tags  # the middle of so long a value is not searched


def test_long_names_and_content_type_are_bounded(settings: Settings) -> None:
    kind = "text/plain; token=" + SECRETS["bearer"][1] + "; x=" + "a b " * 20_000
    raw = [(b"X-" + b"n" * 50_000, b"v"), (b"content-type", kind.encode())]
    http, _ = _http(_builder(settings), raw)
    limit = capture.MAX_HEADER_NAME_CHARS
    assert max(map(len, http.header_order)) < limit + 40 and max(map(len, http.headers)) < limit + 40
    assert any(n.endswith("...[truncated 48978 chars]") for n in http.headers)
    assert (
        http.content_type is not None
        and len(http.content_type) < 13_000
        and "PLANTED" not in http.content_type
    )


def test_ordinary_content_type_is_stored_as_sent(settings: Settings) -> None:
    kind = "multipart/form-data; boundary=4539148803436467"  # the server splits the body with it
    http, _ = _http(_builder(settings), [(b"content-type", kind.encode())])
    assert http.content_type == kind


POLICY: dict[str, Any] = {
    "blocked": ["198.51.100.1"],
    "rate_limited": {"198.51.100.2": 1},
    "deceive": ["198.51.100.3"],
    "tarpit": {"198.51.100.4": 10},
    "decoys": [DecoyRoute(asset_id="a", kind="decoy_path", path="/.env", body="x")],
}
OUTCOMES = {
    "blocked": ("/", "198.51.100.1"),
    "rate_limited": ("/", "198.51.100.2"),
    "deceive": ("/", "198.51.100.3"),
    "tarpit": ("/", "198.51.100.4"),
    "decoy": ("/.env", CLIENT_IP),
    "protected_path": ("/private.txt", CLIENT_IP),
    "too_many_headers": ("/", CLIENT_IP),
    "websocket": ("/", CLIENT_IP),
    "proxy": ("/", CLIENT_IP),
}


@pytest.mark.parametrize("outcome", OUTCOMES)
async def test_every_outcome_masks_a_bounded_amount(
    make_gate: GateFactory, fake_server: FakeServer, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    fake_server.set_policy("v1", **POLICY)
    # The size limit is off: otherwise most of these requests are refused before they get there (see the next test).
    app, gate = await make_gate(protected_paths=["/private.txt"], max_request_header_bytes=0)
    path, ip = OUTCOMES[outcome]
    seen: list[int] = []
    real = capture.redact_headers

    def spy(headers: dict[str, str], *args: Any) -> dict[str, str]:
        seen.append(sum(map(len, headers.values())))
        return real(headers, *args)

    monkeypatch.setattr(capture, "redact_headers", spy)
    if outcome == "rate_limited":  # spend the budget first
        await asgi_call(app, http_scope(path, path.encode(), ip=ip))
    lines = 120 if outcome == "too_many_headers" else 40
    headers = [(b"host", b"h"), *((f"x-{i}".encode(), b"v" * 10_000) for i in range(lines))]
    if outcome == "websocket":
        headers.append((b"upgrade", b"websocket"))
    await asgi_call(app, http_scope(path, path.encode(), ip=ip, headers=headers))
    event = next(
        e
        for e in await events_of(gate, fake_server)
        if e["dataset"] == "gate.http" and "x-0" in e["http"]["headers"]
    )
    expected = "proxy" if outcome == "tarpit" else outcome
    assert event["labels"]["gate.action"] == expected
    # Markers of the values that were left out come on top.
    assert seen and max(seen) <= capture.MAX_RECORDED_HEADER_CHARS + 64 * 40
    assert event["http"]["headers"]["host"] == "h"


@pytest.mark.parametrize("what", ["size", "lines"])
async def test_oversized_headers_get_the_same_answer_on_every_path(
    make_gate: GateFactory, fake_server: FakeServer, upstream: Upstream, what: str
) -> None:
    """Refused or not does not depend on the path; what depends on the client (blocked, rate limited) comes first."""
    fake_server.set_policy("v1", **POLICY)
    app, gate = await make_gate(protected_paths=["/private.txt"])
    big = [(b"x-big", b"v" * 70_000)] if what == "size" else [(b"a", b"1")] * 101
    answers = {}
    for outcome, (path, ip) in OUTCOMES.items():
        if outcome == "rate_limited":
            await asgi_call(app, http_scope(path, path.encode(), ip=ip))
        forwarded = len(upstream.requests)
        headers = [(b"host", b"h"), *big, *([(b"upgrade", b"websocket")] if outcome == "websocket" else [])]
        start, body = await asgi_call(app, http_scope(path, path.encode(), ip=ip, headers=headers))
        sent = [
            (k, b"" if k == b"date" else v) for k, v in start["headers"]
        ]  # the clock goes on between two requests
        answers[outcome] = (start["status"], sent, body["body"])
        assert len(upstream.requests) == forwarded, outcome
    assert answers.pop("blocked")[0] == 403 and answers.pop("rate_limited")[0] == 429
    first = answers["proxy"]
    assert first[0] == 431 and all(a == first for a in answers.values()), answers
    refused = [e for e in await events_of(gate, fake_server) if e["http"]["status"] == 431]
    assert len(refused) == len(answers)
    tag = "gate:headers_too_large" if what == "size" else "gate:too_many_headers"
    assert all(tag in e["tags"] for e in refused)


async def test_size_limit_counts_names_values_and_line_ends(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    app, gate = await make_gate(max_request_header_bytes=1000)
    fits = [(b"host", b"h"), (b"x-a", b"v" * (1000 - 9 - 7))]
    sent = await asgi_call(app, http_scope("/", b"/", headers=fits))
    assert sent[0]["status"] == 200 and len(upstream.requests) == 1
    sent = await asgi_call(app, http_scope("/", b"/", headers=[fits[0], (b"x-a", fits[1][1] + b"v")]))
    assert sent[0]["status"] == 431 and len(upstream.requests) == 1
    refused = next(e for e in await events_of(gate, fake_server) if e["http"]["status"] == 431)
    assert refused["labels"]["gate.header_bytes"] == "1001"
    assert refused["labels"]["gate.action"] == "headers_too_large"
    assert refused["http"]["headers"]["x-a"].startswith("vvv")  # small enough for the event


async def test_a_forwarded_request_has_no_header_left_out_by_default(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    """The default of the setting and the room in the event belong together."""
    assert GateSettings.model_fields["max_request_header_bytes"].default <= capture.MAX_RECORDED_HEADER_CHARS
    app, gate = await make_gate()
    raw = [(b"host", b"h"), *((f"x-{i}".encode(), b"v" * 1000) for i in range(60))]
    await asgi_call(app, http_scope("/", b"/", headers=raw))
    assert len(upstream.requests) == 1
    (event,) = await events_of(gate, fake_server)
    assert "gate:truncated" not in event["tags"] and event["http"]["headers"]["x-59"] == "v" * 1000


async def test_size_limit_can_be_disabled(make_gate: GateFactory, upstream: Upstream) -> None:
    app, _ = await make_gate(max_request_header_bytes=0)
    sent = await asgi_call(app, http_scope("/", b"/", headers=[(b"host", b"h"), (b"x-a", b"v" * 200_000)]))
    assert sent[0]["status"] == 200 and len(upstream.requests) == 1


async def test_refused_request_keeps_both_ends_of_its_lines(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    app, gate = await make_gate()
    n = MAX_REFUSED_HEADER_LINES * 2
    raw = [(b"host", b"h"), *[(b"a", b"1")] * n, (b"user-agent", b"sqlmap/1.8")]
    sent = await asgi_call(app, http_scope("/", b"/", headers=raw))
    assert sent[0]["status"] == 431 and upstream.requests == []
    (event,) = await events_of(gate, fake_server)
    assert event["labels"]["gate.header_count"] == str(n + 2)
    assert int(event["labels"]["gate.headers_dropped"]) == n + 2 - MAX_REFUSED_HEADER_LINES - 1
    assert event["http"]["headers"]["host"] == "h" and event["http"]["user_agent"] == "sqlmap/1.8"
    assert "gate:duplicate_header" not in event["tags"]


def test_oversized_credential_header_has_no_reference() -> None:
    refs = CredentialRefs(b"k" * 32)
    assert refs.of([(b"cookie", b"sid=abc")]) is not None
    assert refs.of([(b"cookie", b"sid=abc; x=" + b"v" * MAX_CREDENTIAL_CHARS)]) is None


def test_total_counts_lines_that_were_not_passed() -> None:
    cap = capture_headers([(b"host", b"h")], total=9)
    assert cap.total == 9 and cap.dropped == 8 and cap.truncated
