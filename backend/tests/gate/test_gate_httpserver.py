"""``gate.httpserver``: the limit while the headers are read, against a real uvicorn on a loopback socket.

It overrides methods uvicorn does not document. If an update renames one, these tests fail; nothing else would.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
from collections.abc import AsyncIterator
from typing import Any

import pytest
import uvicorn

from tokiwa.gate import httpserver
from tokiwa.gate.httpserver import HEADER_TOTALS, header_bytes, limited_protocol, read_limit

LIMIT = 2000
LINES = 100


class App:
    def __init__(self) -> None:
        self.scopes: list[dict[str, Any]] = []

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        self.scopes.append(scope)
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"ok"})


@pytest.fixture
async def served(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[tuple[App, int]]:
    monkeypatch.setattr(httpserver, "read_limit", lambda _max_bytes: 100_000)
    app = App()
    config = uvicorn.Config(
        app, host="127.0.0.1", port=0, lifespan="off", log_level="error", http=limited_protocol(LIMIT, LINES)
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:  # noqa: ASYNC110 - uvicorn has no event for it
        await asyncio.sleep(0.01)
    yield app, server.servers[0].sockets[0].getsockname()[1]
    server.should_exit = True
    await task


async def _answer(reader: asyncio.StreamReader) -> bytes:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    return head + await reader.readexactly(2) if b" 200 " in head else head


async def _send(port: int, raw: bytes) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    return reader, writer


async def test_ordinary_requests_are_passed_on_unchanged(served: tuple[App, int]) -> None:
    app, port = served
    raw = b"GET /a?b=1 HTTP/1.1\r\nHost: h\r\nX-Note: " + b"v" * 1900 + b"\r\n\r\n"
    reader, writer = await _send(port, raw * 2)  # two on one connection, in one piece
    for _ in range(2):
        assert b" 200 " in await _answer(reader)
    writer.close()
    for scope in app.scopes:
        assert scope["headers"] == [(b"host", b"h"), (b"x-note", b"v" * 1900)]
        assert HEADER_TOTALS not in scope.get("extensions", {})


async def test_lines_over_the_size_are_counted_and_not_kept(served: tuple[App, int]) -> None:
    app, port = served
    sent = [
        (b"host", b"h"),
        *[(b"x-pad", b"v" * 500)] * 40,
        (b"x-huge", b"v" * 9000),
        (b"x-forwarded-for", b"192.0.2.1"),
    ]
    raw = b"GET / HTTP/1.1\r\n" + b"".join(k + b": " + v + b"\r\n" for k, v in sent) + b"\r\n"
    reader, writer = await _send(port, raw + b"GET /next HTTP/1.1\r\nHost: h\r\n\r\n")
    assert b" 200 " in await _answer(reader)
    assert b" 200 " in await _answer(reader)  # the connection is still good, and the counters start again
    writer.close()
    first, second = app.scopes
    assert first["extensions"][HEADER_TOTALS] == {"lines": len(sent), "bytes": header_bytes(sent)}
    assert first["headers"][0] == (b"host", b"h")
    assert first["headers"][-1] == (b"x-forwarded-for", b"192.0.2.1")  # what a proxy adds at the end
    assert len(first["headers"]) < 25 and b"x-huge" not in dict(first["headers"])
    assert second["path"] == "/next" and HEADER_TOTALS not in second.get("extensions", {})


@pytest.mark.parametrize(
    "extra", [b"X-Big: " + b"v" * 3000 + b"\r\n", b"a: 1\r\n" * 101], ids=["size", "lines"]
)
async def test_websocket_requests_over_a_limit_stay_http(served: tuple[App, int], extra: bytes) -> None:
    app, port = served
    head = b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
    head += b"Sec-WebSocket-Key: " + base64.b64encode(bytes(16)) + b"\r\n"
    small, writer = await _send(port, head + b"\r\n")
    await asyncio.wait_for(small.read(1), 5)
    writer.close()
    assert app.scopes[0]["type"] == "websocket"  # as before
    reader, writer = await _send(port, head + extra + b"\r\n")
    assert b" 200 " in await _answer(reader)
    writer.close()
    assert app.scopes[1]["type"] == "http"


@pytest.mark.parametrize("unit", [b"v", b"\r\nx: 1"], ids=["one-line", "many-lines"])
async def test_headers_without_an_end_are_not_read_to_the_end(served: tuple[App, int], unit: bytes) -> None:
    app, port = served
    reader, writer = await _send(
        port, b"GET /p HTTP/1.1\r\nHost: h\r\nX-Note: v" + unit * (150_000 // len(unit))
    )
    # The application decides, then the connection is closed. A client that is still sending may see only a reset.
    with contextlib.suppress(ConnectionResetError):
        assert b" 200 " in await asyncio.wait_for(reader.read(), 5)
    writer.close()
    (scope,) = app.scopes
    assert scope["path"] == "/p" and scope["headers"][0] == (b"host", b"h")
    assert scope["extensions"][HEADER_TOTALS]["bytes"] > 100_000


async def test_a_target_without_an_end_is_a_bad_request(served: tuple[App, int]) -> None:
    app, port = served
    reader, writer = await _send(port, b"GET /" + b"a" * 150_000)
    assert b" 400 " in await _answer(reader)
    writer.close()
    assert app.scopes == []


def test_limits_of_zero_leave_uvicorn_as_it_is() -> None:
    assert limited_protocol(0, 0) == "auto"
    assert isinstance(limited_protocol(0, 100), type) and isinstance(limited_protocol(1000, 0), type)
    assert read_limit(64 * 1024) == 1024 * 1024 and read_limit(1024 * 1024) == 4 * 1024 * 1024
