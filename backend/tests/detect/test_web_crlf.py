"""web.crlf_injection (audit #50 e)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from api_helpers import FORM, J, run

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.schemas.events import Event

ATTACKS: list[tuple[str, dict[str, Any], str]] = [
    ("query_set_cookie", {"path": "/redirect", "query": "url=/%0d%0aSet-Cookie:%20sess=evil"}, "high"),
    ("query_lf_only", {"path": "/redirect", "query": "url=/x%0aSet-Cookie:a=b"}, "high"),
    ("double_encoded", {"path": "/r", "query": "u=%250d%250aSet-Cookie:%20a=b"}, "high"),
    ("path_set_cookie", {"path": "/redirect/%0d%0aSet-Cookie:%20a=b"}, "high"),
    (
        "response_splitting",
        {"path": "/r", "query": "u=%0d%0aContent-Length:%200%0d%0a%0d%0aHTTP/1.1%20200%20OK"},
        "high",
    ),
    ("status_line", {"path": "/r", "query": "u=x%0d%0aHTTP/1.1%20200%20OK"}, "high"),
    ("location_in_query", {"path": "/r", "query": "u=x%0d%0aLocation:%20https://evil.example"}, "medium"),
    ("custom_header", {"path": "/r", "query": "u=x%0d%0aX-Forwarded-Host:%20evil.example"}, "medium"),
    ("cors_header", {"path": "/r", "query": "u=x%0aAccess-Control-Allow-Origin:%20*"}, "medium"),
    ("unicode_crlf", {"path": "/r", "query": "u=x%E5%98%8A%E5%98%8DSet-Cookie:a=b"}, "high"),
    ("tab_before_name", {"path": "/r", "query": "u=x%0d%0a%20Set-Cookie:a=b"}, "high"),
    (
        "form_body_set_cookie",
        {"path": "/x", "method": "POST", "headers": FORM, "body": "lang=en%0d%0aSet-Cookie:a=b"},
        "high",
    ),
    (
        "json_value_set_cookie",
        {"path": "/x", "method": "POST", "headers": J, "body": '{"lang":"en\\r\\nSet-Cookie: a=b"}'},
        "high",
    ),
]


@pytest.mark.parametrize("name,req,severity", ATTACKS, ids=[c[0] for c in ATTACKS])
async def test_crlf_detected(
    name: str,
    req: dict[str, Any],
    severity: str,
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    out = await run(det("web.crlf_injection"), settings, make_http_event, **req)
    assert len(out) == 1, name
    assert out[0].severity == severity
    assert out[0].fingerprint.startswith("web.crlf_injection|203.0.113.10|")


MULTIPART = (
    '--BB\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\n'
    "GET / HTTP/1.1\r\nHost: x\r\nSet-Cookie: a=b\r\n\r\n--BB--\r\n"
)

BENIGN: list[tuple[str, dict[str, Any]]] = [
    ("bare_crlf", {"path": "/r", "query": "u=%0d%0a"}),
    ("crlf_then_text", {"path": "/r", "query": "msg=hello%0d%0aworld"}),
    (
        "textarea_location_line",
        {"path": "/jobs", "method": "POST", "headers": FORM, "body": "d=Title:%20Dev%0d%0aLocation:%20Tokyo"},
    ),
    (
        "textarea_header_like_json",
        {
            "path": "/jobs",
            "method": "POST",
            "headers": J,
            "body": '{"d":"Title: Dev\\nLocation: Tokyo\\nLink: x"}',
        },
    ),
    ("colon_without_break", {"path": "/r", "query": "u=set-cookie:a"}),
    ("whole_unstructured_body", {"path": "/x", "method": "POST", "body": "intro\r\nSet-Cookie: x\r\n"}),
    (
        "multipart_file_content",
        {
            "path": "/up",
            "method": "POST",
            "headers": {"content-type": "multipart/form-data; boundary=BB"},
            "body": MULTIPART,
        },
    ),
]


@pytest.mark.parametrize("name,req", BENIGN, ids=[c[0] for c in BENIGN])
async def test_crlf_benign(
    name: str,
    req: dict[str, Any],
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
) -> None:
    assert await run(det("web.crlf_injection"), settings, make_http_event, **req) == [], name
