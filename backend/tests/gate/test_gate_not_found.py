"""``gate.not_found_*``: the operator's own "not found" answer for protected paths and the deceive 404 (#246, C).

One response serves both, so neither can give the other away; anything unusable refuses start-up instead of falling
back to the built-in page.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from gate_helpers import CLIENT_IP, FakeServer, GateFactory, Upstream, client_for, events_of

from tokiwa.config import ConfigError, GateSettings
from tokiwa.gate.app import GENERIC_404, create_gate_app
from tokiwa.gate.notfound import MAX_BODY_BYTES, NotFoundResponse

NF_BODY = b"<html><body><h1>Oops</h1><p>nothing here (shop)</p></body></html>\n"
NF_HEADERS = {"X-Powered-By": "Express", "Vary": "Accept-Encoding", "Server": "nginx/1.25.3"}


def _body_file(tmp_path: Path, data: bytes = NF_BODY, name: str = "404.html") -> Path:
    f = tmp_path / name
    f.write_bytes(data)
    return f


def _configured(tmp_path: Path, **kw: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "protected_paths": ["/.env"],
        "not_found_status": 404,
        "not_found_body_file": _body_file(tmp_path),
        "not_found_content_type": "text/html; charset=UTF-8",
        "not_found_headers": dict(NF_HEADERS),
    }
    cfg.update(kw)
    return cfg


def _names(r: httpx.Response) -> list[str]:
    return sorted(k.lower() for k in r.headers)


# ------------------------------------------------------------------------------------------------ same answer


async def test_protected_path_and_deceive_404_are_the_same_configured_answer(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, tmp_path: Path
) -> None:
    fake_server.set_policy("v1", deceive=[CLIENT_IP])
    app, gate = await make_gate(**_configured(tmp_path))
    async with client_for(app) as c:
        protected = await c.get("/.env")
        generic = await c.get("/no-such-page")  # deceive, no route: gate:decoy_generic
    assert protected.status_code == generic.status_code == 404
    assert protected.content == generic.content == NF_BODY
    assert _names(protected) == _names(generic)
    for name in ("content-type", "x-powered-by", "vary", "server", "cache-control"):
        assert protected.headers[name] == generic.headers[name], name
    assert protected.headers["content-type"] == "text/html; charset=UTF-8"
    assert protected.headers["x-powered-by"] == "Express"
    assert protected.headers["cache-control"] == "no-store"  # kept (a deceive 404 is meant for one client)
    assert "date" in protected.headers
    assert upstream.requests == []  # neither was forwarded
    tags = [e["tags"] for e in await events_of(gate, fake_server)]
    assert any("gate:protected_path" in t for t in tags) and any("gate:decoy_generic" in t for t in tags)


async def test_a_configured_server_header_replaces_the_learned_one_without_duplicating(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, tmp_path: Path
) -> None:
    fake_server.set_policy("v1")
    app, _gate = await make_gate(**_configured(tmp_path))
    async with client_for(app) as c:
        await c.get("/shop")  # the upstream's own answer teaches the Gate its Server header
        r = await c.get("/.env")
    assert r.headers.get_list("server") == ["nginx/1.25.3"]


async def test_without_a_configured_server_header_the_learned_one_is_still_used(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, tmp_path: Path
) -> None:
    fake_server.set_policy("v1")
    app, gate = await make_gate(**_configured(tmp_path, not_found_headers={"X-Powered-By": "Express"}))
    gate._upstream_server = b"upstream-says"
    async with client_for(app) as c:
        r = await c.get("/.env")
    assert r.headers.get_list("server") == ["upstream-says"]


@pytest.mark.parametrize("status", [200, 400, 403, 404, 410, 499])
async def test_allowed_statuses_are_used(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, tmp_path: Path, status: int
) -> None:
    fake_server.set_policy("v1")
    app, _gate = await make_gate(protected_paths=["/.env"], not_found_status=status)
    async with client_for(app) as c:
        r = await c.get("/.env")
        head = await c.head("/.env")
    assert r.status_code == status and r.content == GENERIC_404  # no file set: the built-in body
    assert head.status_code == status and head.content == b""
    assert upstream.requests == []


async def test_status_200_spa_fallback_for_the_protected_path_is_never_forwarded(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, tmp_path: Path
) -> None:
    fake_server.set_policy("v1")
    shell = b"<!doctype html><div id=root></div><script src=/app.js></script>"
    app, gate = await make_gate(
        **_configured(
            tmp_path, not_found_status=200, not_found_body_file=_body_file(tmp_path, shell, "shell.html")
        )
    )
    async with client_for(app) as c:
        r = await c.post("/.env", content=b"x=1")
    assert r.status_code == 200 and r.content == shell
    assert upstream.requests == []
    (event,) = await events_of(gate, fake_server)
    assert event["http"]["status"] == 200
    assert "gate:protected_path" in event["tags"]  # still marked as the Gate's own answer


async def test_protected_path_never_reaches_the_upstream_with_a_configured_answer(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, tmp_path: Path
) -> None:
    fake_server.set_policy("v1")
    app, _gate = await make_gate(**_configured(tmp_path))
    async with client_for(app) as c:
        for method in ("GET", "POST", "PUT", "DELETE", "OPTIONS"):
            r = await c.request(method, "/.ENV;x", content=b"a=1" if method in ("POST", "PUT") else None)
            assert r.status_code == 404
    assert upstream.requests == []


# ------------------------------------------------------------------------------------------------ unchanged default


async def test_unset_keeps_the_built_in_page_byte_for_byte(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1", deceive=[CLIENT_IP])
    app, gate = await make_gate(protected_paths=["/.env"])
    assert gate.not_found.mode == "generic"
    async with client_for(app) as c:
        protected = await c.get("/.env")
        generic = await c.get("/no-such-page")
    for r in (protected, generic):
        assert r.status_code == 404
        assert r.content == GENERIC_404
        assert r.headers["content-type"] == "text/html; charset=utf-8"
        assert _names(r) == ["cache-control", "content-length", "content-type", "date"]
        assert r.headers["cache-control"] == "no-store"
    assert NotFoundResponse.build(GateSettings()).body is GENERIC_404


# ------------------------------------------------------------------------------------------------ refused configs


def _refuses(tmp_path: Path, match: str, **kw: Any) -> None:
    with pytest.raises(ConfigError, match=match):
        create_gate_app(
            GateSettings(
                upstream="http://upstream.test",
                server_url="http://tokiwa.test",
                ingest_token="tkw_t",
                allow_insecure_server=True,
                **kw,
            )
        )


def test_missing_body_file_refuses_start(tmp_path: Path) -> None:
    _refuses(tmp_path, "not_found_body_file", not_found_body_file=tmp_path / "nope.html")


def test_a_directory_as_body_file_refuses_start(tmp_path: Path) -> None:
    _refuses(tmp_path, "not_found_body_file", not_found_body_file=tmp_path)


def test_empty_body_file_refuses_start(tmp_path: Path) -> None:
    _refuses(tmp_path, "empty", not_found_body_file=_body_file(tmp_path, b""))


def test_too_big_body_file_refuses_start(tmp_path: Path) -> None:
    _refuses(tmp_path, "limit", not_found_body_file=_body_file(tmp_path, b"x" * (MAX_BODY_BYTES + 1)))


def test_body_file_at_the_limit_is_accepted(tmp_path: Path) -> None:
    app = create_gate_app(
        GateSettings(
            upstream="http://upstream.test",
            server_url="http://tokiwa.test",
            ingest_token="tkw_t",
            allow_insecure_server=True,
            not_found_body_file=_body_file(tmp_path, b"x" * MAX_BODY_BYTES),
        )
    )
    assert app.state.gate.not_found.mode == "configured"


@pytest.mark.parametrize("status", [0, 199, 201, 204, 301, 302, 308, 399, 500, 503, 600])
def test_status_outside_200_and_4xx_refuses_start(tmp_path: Path, status: int) -> None:
    _refuses(tmp_path, "not_found_status", not_found_status=status)


@pytest.mark.parametrize("name", ["Set-Cookie", "set-cookie", "SET-COOKIE", " Set-Cookie "])
def test_set_cookie_refuses_start(tmp_path: Path, name: str) -> None:
    _refuses(tmp_path, "set-cookie|Set-Cookie|session", not_found_headers={name: "sid=1"})


@pytest.mark.parametrize(
    "name",
    ["Content-Length", "Content-Type", "Content-Encoding", "Transfer-Encoding", "Connection", "Keep-Alive",
     "Upgrade", "Date", "Cache-Control", "CDN-Cache-Control", "Surrogate-Control"],
)  # fmt: skip
def test_gate_owned_and_hop_by_hop_headers_refuse_start(tmp_path: Path, name: str) -> None:
    _refuses(tmp_path, "refused", not_found_headers={name: "x"})


@pytest.mark.parametrize("value", ["a\r\nSet-Cookie: x=1", "a\nb", "a\rb", "a\x00b"])
def test_control_characters_in_a_header_value_refuse_start(tmp_path: Path, value: str) -> None:
    _refuses(tmp_path, "CR / LF / NUL", not_found_headers={"X-Test": value})


@pytest.mark.parametrize("name", ["X-A\r\nB", "X A", "X:A", "", "  ", "X\x00A", "名前"])
def test_bad_header_names_refuse_start(tmp_path: Path, name: str) -> None:
    _refuses(tmp_path, "header name", not_found_headers={name: "x"})


def test_non_latin1_header_value_refuses_start(tmp_path: Path) -> None:
    _refuses(tmp_path, "Latin-1", not_found_headers={"X-Test": "日本語"})


def test_the_same_header_twice_in_different_case_refuses_start(tmp_path: Path) -> None:
    _refuses(tmp_path, "twice", not_found_headers={"X-Test": "1", "x-test": "2"})


@pytest.mark.parametrize("value", ["text/html\r\nSet-Cookie: x=1", "text/html\x00", ""])
def test_bad_content_type_refuses_start(tmp_path: Path, value: str) -> None:
    _refuses(tmp_path, "not_found_content_type", not_found_content_type=value)


def test_too_many_headers_refuse_start(tmp_path: Path) -> None:
    _refuses(tmp_path, "limit", not_found_headers={f"X-H{i}": "1" for i in range(33)})


# ------------------------------------------------------------------------------------------------ health


async def test_health_shows_the_mode_to_operators_only(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, tmp_path: Path
) -> None:
    fake_server.set_policy("v1")
    app, _gate = await make_gate()
    async with client_for(app, ip="127.0.0.1") as c:
        assert (await c.get("/__tokiwa/health")).json()["not_found"] == "generic"
    app2, _gate2 = await make_gate(**_configured(tmp_path))
    async with client_for(app2, ip="127.0.0.1") as c:
        local = (await c.get("/__tokiwa/health")).json()
    async with client_for(app2, ip="8.8.4.4") as c:
        public = (await c.get("/__tokiwa/health")).json()
    assert local["not_found"] == "configured"
    assert public == {"status": "ok"}
    text = str(local)
    assert "Oops" not in text and "404.html" not in text and "/.env" not in text  # no body, no file, no paths
