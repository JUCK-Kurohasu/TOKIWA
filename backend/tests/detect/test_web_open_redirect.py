"""web.open_redirect (audit #50 e)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from api_helpers import FORM, run

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.schemas.events import Event

ATTACKS: list[tuple[str, dict[str, Any], str]] = [
    ("scheme_relative", {"path": "/login", "query": "next=//evil.example/"}, "medium"),
    ("backslash_slash", {"path": "/login", "query": "next=/%5Cevil.example"}, "medium"),
    ("slash_backslash", {"path": "/login", "query": "next=%5C/evil.example"}, "medium"),
    ("double_backslash", {"path": "/login", "query": "continue=%5C%5Cevil.example"}, "medium"),
    ("tab_inside", {"path": "/login", "query": "next=/%09/evil.example"}, "medium"),
    ("triple_slash_scheme", {"path": "/login", "query": "next=https:///evil.example/x"}, "medium"),
    ("userinfo_trick", {"path": "/login", "query": "next=https://app.lab@evil.example/"}, "medium"),
    ("double_encoded", {"path": "/login", "query": "next=%252F%252Fevil.example"}, "medium"),
    ("absolute_https", {"path": "/login", "query": "returnUrl=https://evil.example/"}, "low"),
    ("absolute_with_port", {"path": "/login", "query": "redirect_to=http://evil.example:8080/x"}, "low"),
    ("camel_case_name", {"path": "/sso", "query": "ReturnTo=https://evil.example"}, "low"),
    ("bracketed_name", {"path": "/sso", "query": "state[redirect]=//evil.example"}, "medium"),
    (
        "form_body",
        {"path": "/login", "method": "POST", "headers": FORM, "body": "user=a&next=//evil.example"},
        "medium",
    ),
    ("oauth_uri_bypass", {"path": "/authorize", "query": "redirect_uri=//evil.example/cb"}, "medium"),
]


@pytest.mark.parametrize("name,req,severity", ATTACKS, ids=[c[0] for c in ATTACKS])
async def test_open_redirect_detected(
    name: str,
    req: dict[str, Any],
    severity: str,
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    out = await run(det("web.open_redirect"), settings, make_http_event, **req)
    assert len(out) == 1, name
    assert out[0].severity == severity
    assert out[0].details["target_hosts"] == ["evil.example"]
    assert out[0].fingerprint.startswith("web.open_redirect|203.0.113.10|")


BENIGN: list[tuple[str, dict[str, Any]]] = [
    ("relative_path", {"path": "/login", "query": "next=/dashboard"}),
    ("relative_with_query", {"path": "/login", "query": "next=%2Fsearch%3Fq%3Da%2F%2Fb%26x%3D1"}),
    ("same_host_absolute", {"path": "/login", "query": "next=http://app.lab/account"}),
    ("same_host_other_port", {"path": "/login", "query": "next=https://app.lab:8443/account"}),
    ("oauth_redirect_uri", {"path": "/authorize", "query": "redirect_uri=https://client.example/cb&state=1"}),
    ("not_a_redirect_param", {"path": "/share", "query": "url=https://news.example/a&title=x"}),
    ("param_value_is_text", {"path": "/login", "query": "next=home"}),
    ("scheme_only_word", {"path": "/login", "query": "next=https"}),
    ("mailto", {"path": "/login", "query": "next=mailto:a@b.example"}),
    ("empty", {"path": "/login", "query": "next="}),
]


@pytest.mark.parametrize("name,req", BENIGN, ids=[c[0] for c in BENIGN])
async def test_open_redirect_benign(
    name: str,
    req: dict[str, Any],
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    assert await run(det("web.open_redirect"), settings, make_http_event, **req) == [], name


async def test_trusted_hosts_and_param_names_are_configurable(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    req: dict[str, Any] = {"path": "/login", "query": "next=https://sso.corp.example/x"}
    assert len(await run(det("web.open_redirect"), settings, make_http_event, **req)) == 1
    settings.detection.web.redirect_trusted_hosts = ["corp.example"]
    assert await run(det("web.open_redirect"), settings, make_http_event, **req) == []
    # a bypass spelling to a trusted host is not an off-site redirect either
    other: dict[str, Any] = {"path": "/x", "query": "link=https://evil.example/"}
    assert await run(det("web.open_redirect"), settings, make_http_event, **other) == []
    settings.detection.web.redirect_params = ["link"]
    assert len(await run(det("web.open_redirect"), settings, make_http_event, **other)) == 1
