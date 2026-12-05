"""web.host_header_poisoning (audit #50 e)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from api_helpers import J, run

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.detect.context import DetectionContext
from tokiwa.schemas.events import Event

RESET = {"path": "/api/forgot-password", "method": "POST", "headers": J, "body": '{"email":"v@corp.example"}'}


def hdr(**extra: str) -> dict[str, Any]:
    return {**RESET, "headers": {**J, **{k.replace("_", "-"): v for k, v in extra.items()}}}


async def test_client_supplied_forwarded_host_on_a_gate_event(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    [d] = await run(
        det("web.host_header_poisoning"),
        settings,
        make_http_event,
        **hdr(x_forwarded_host="evil.example"),
    )
    assert d.severity == "medium"
    assert d.details["signatures"] == ["host_header.forwarded_mismatch"]
    assert d.details["client_supplied"] is True and d.details["reset_like_path"] is True
    assert "reset_path" in d.tags
    assert d.fingerprint.startswith("web.host_header_poisoning|203.0.113.10|")


async def test_trusted_proxy_forwarded_host_is_not_client_supplied(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    # gate.peer_ip is set only when a configured trusted proxy forwarded the request
    out = await run(
        det("web.host_header_poisoning"),
        settings,
        make_http_event,
        labels={"gate.peer_ip": "10.0.0.1"},
        **hdr(x_forwarded_host="www.corp.example"),
    )
    assert out == []


async def test_log_sensor_behind_a_proxy_is_quiet_without_an_allow_list(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    ev = make_http_event(**hdr(x_forwarded_host="www.corp.example"))
    ev.dataset = "nginx.access"
    assert await det("web.host_header_poisoning").process(ev, DetectionContext(settings)) == []


async def test_allow_list_flags_unknown_forwarded_and_host(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    settings.detection.web.host_allowed = ["app.lab", "corp.example"]
    d = det("web.host_header_poisoning")
    assert await run(d, settings, make_http_event, **hdr(x_forwarded_host="login.corp.example")) == []
    [bad] = await run(
        d,
        settings,
        make_http_event,
        labels={"gate.peer_ip": "10.0.0.1"},
        **hdr(x_forwarded_host="evil.example"),
    )
    assert bad.details["signatures"] == ["host_header.forwarded_mismatch"]
    ev = make_http_event("/", headers={"host": "evil.example"})
    ev.http.host = "evil.example"  # type: ignore[union-attr]
    [unk] = await d.process(ev, DetectionContext(settings))
    assert unk.details["signatures"] == ["host_header.unknown_host"]


@pytest.mark.parametrize(
    "host,expected",
    [
        ("evil.example/x", True),
        ("app.lab@evil.example", True),
        ("http://evil.example", True),
        ("app.lab:abc", True),
        ("app.lab:80 evil", True),
        ("[REDACTED:email]", True),
        ("app.lab\\evil", True),
        ("app.lab", False),
        ("app.lab:8443", False),
        ("localhost", False),
        ("10.0.0.5:8080", False),
        ("[::1]:8080", False),
        ("my_host.internal", False),
        ("APP.LAB.", False),
    ],
)
async def test_malformed_host(
    host: str,
    expected: bool,
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    ev = make_http_event("/", headers={"user-agent": "x"})
    assert ev.http is not None
    ev.http.host = host
    out = await det("web.host_header_poisoning").process(ev, DetectionContext(settings))
    assert bool(out) is expected, host
    if expected:
        assert out[0].details["signatures"] == ["host_header.malformed"]


async def test_malformed_forwarded_host_and_forwarded_param(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    d = det("web.host_header_poisoning")
    [a] = await run(
        d,
        settings,
        make_http_event,
        labels={"gate.peer_ip": "10.0.0.1"},
        **hdr(x_forwarded_host="evil.example/path"),
    )
    assert a.details["signatures"] == ["host_header.malformed"]
    [b] = await run(
        d, settings, make_http_event, **hdr(forwarded="for=1.2.3.4;host=evil.example;proto=https")
    )
    assert b.details["signatures"] == ["host_header.forwarded_mismatch"]
    # a proxy chain with the real host in it is not a mismatch of that token
    assert await run(d, settings, make_http_event, **hdr(x_forwarded_host="app.lab, app.lab")) == []
