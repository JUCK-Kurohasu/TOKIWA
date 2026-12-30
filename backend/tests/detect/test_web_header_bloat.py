"""web.header_bloat (audit #58): sender-chosen header padding is reported, ordinary big headers stay quiet.

Observation mode by default: every alert is INFO with ``severity_if_enforced`` (decision of the #58 lane, same as
``net.prefix_rotation``).
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable

import pytest

from tokiwa.config import RedactionSettings, Settings
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.detectors import web_header_bloat
from tokiwa.detect.engine import DetectionEngine
from tokiwa.gate.capture import EventBuilder, Exchange
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.events import Event

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
RULE = "web.header_bloat"


def gate_event(headers: list[tuple[str, str]]) -> Event:
    ex = Exchange(
        method="GET",
        scheme="http",
        path="/",
        query="",
        raw_headers=[(k.encode(), v.encode()) for k, v in headers],
        client_ip="203.0.113.10",
        client_port=50000,
        server_ip="10.0.0.5",
        server_port=8080,
    )
    ex.body.limit = 4096
    ex.body.complete = True
    ex.status = 200
    builder = EventBuilder(sensor_id="gate-test", capture_body_bytes=4096, redaction=RedactionSettings())
    return builder.build(ex)[0]


async def run(settings: Settings, ev: Event) -> list[AlertDraft]:
    det = DetectionEngine(settings).all_detectors()[RULE]
    assert det.accepts(ev)
    return await det.process(ev, DetectionContext(settings))


def browser_headers() -> list[tuple[str, str]]:
    return [
        ("host", "app.lab"),
        ("user-agent", UA),
        ("accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"),
        ("accept-language", "ja,en;q=0.8"),
        ("accept-encoding", "gzip, deflate, br"),
        ("sec-fetch-site", "none"),
        ("sec-fetch-mode", "navigate"),
    ]


def _jwt(claims_chars: int) -> str:
    def b64(obj: object) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return (
        f"{b64({'alg': 'RS256', 'typ': 'JWT'})}.{b64({'sub': 'u', 'blob': 'x' * claims_chars})}.{'s' * 342}"
    )


async def test_long_header_names_are_reported_as_info(settings: Settings) -> None:
    pad = [(f"x-pad-{i:02d}-" + "n" * 500, "1") for i in range(30)]
    [d] = await run(settings, gate_event([*browser_headers(), *pad]))
    assert d.severity == "info"  # observation mode
    assert d.details["severity_if_enforced"] == "low" and "observe_only" in d.tags
    assert {"header_bloat.name", "header_bloat.names"} <= set(d.details["signatures"])
    assert d.details["longest_name"] > 500
    assert all(len(n) <= 40 or n.endswith("…") or len(n) < 60 for n in d.details["long_name_sample"])
    assert d.fingerprint == f"{RULE}|203.0.113.10|header_bloat.name"


async def test_enforced_mode_is_low(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web_header_bloat, "OBSERVE_ONLY", False)
    [d] = await run(settings, gate_event([*browser_headers(), ("x-" + "n" * 100, "1")]))
    assert d.severity == "low" and "severity_if_enforced" not in d.details


async def test_one_oversized_value_in_a_custom_header(settings: Settings) -> None:
    [d] = await run(settings, gate_event([*browser_headers(), ("x-trace", "v" * 6000)]))
    assert d.details["signatures"] == ["header_bloat.value"] and d.severity == "info"


@pytest.mark.parametrize(
    "headers",
    [
        pytest.param([("cookie", "a=" + "b" * 7000)], id="large-cookie"),
        pytest.param([("cookie", "a=" + "b" * 5000), ("cookie", "c=" + "d" * 5000)], id="split-cookies"),
        pytest.param([("authorization", "Bearer " + _jwt(3000))], id="jwt-authorization"),
        pytest.param([("x-access-token", _jwt(1500))], id="jwt-custom-header-under-4k"),
        pytest.param(
            [("accept", ",".join(f"application/vnd.example.v{i}+json;q=0.{i % 9}" for i in range(40)))],
            id="long-accept",
        ),
        pytest.param([("referer", "https://app.lab/search?q=" + "q" * 6000)], id="long-referer"),
        pytest.param(
            [(f"sec-ch-ua-{n}", '"x"') for n in ("arch", "bitness", "model", "platform-version", "wow64")]
            + [("access-control-request-headers", "authorization,content-type,x-requested-with")],
            id="client-hints-and-cors",
        ),
    ],
)
async def test_benign_big_headers_stay_quiet(settings: Settings, headers: list[tuple[str, str]]) -> None:
    assert await run(settings, gate_event([*browser_headers(), *headers])) == []


async def test_plain_event_without_gate_capture_is_quiet(
    settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    assert await run(settings, make_http_event("/")) == []


async def test_a_value_the_gate_left_out_counts_with_its_length(settings: Settings) -> None:
    """Too long for the event (``capture.MAX_RECORDED_HEADER_CHARS``): only a short marker is recorded."""
    ev = gate_event([*browser_headers(), ("x-note", "A" * 100_000)])
    assert ev.http is not None and len(ev.http.headers["x-note"]) < 100
    (d,) = await run(settings, ev)
    assert d.details["signatures"] == ["header_bloat.value"] and d.details["long_value_headers"] == ["x-note"]
