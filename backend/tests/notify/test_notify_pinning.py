"""Issues #103 / #230: the connection goes to the address that passed the check (DNS rebinding), offline.

Names used here never resolve for real: the resolver (``outbound._resolve``) is replaced by a fake that answers a
public address at check time and an internal one afterwards - what a rebinding DNS server does. A recording network
backend stands in for TCP, so the tests show *which address a connection was opened to* and which host name the
request, the TLS handshake and the certificate check use.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import threading
from typing import Any

import httpcore
import httpx
import pytest
import respx

from tokiwa.config import NotifySettings
from tokiwa.notify import channels, outbound
from tokiwa.notify.channels import EmailChannelConfig, _send_email_sync, deliver, email_message
from tokiwa.notify.outbound import (
    DeliveryError,
    OutboundBlocked,
    PinnedTransport,
    check_host,
    post_json,
    uses_env_proxy,
)
from tokiwa.notify.render import Notification
from tokiwa.schemas.common import Severity
from tokiwa.schemas.response import ChannelKind

PUBLIC = "93.184.215.14"
INTERNAL = "127.0.0.1"


@pytest.fixture(autouse=True)
def _no_env_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        monkeypatch.delenv(key, raising=False)


class RebindingDNS:
    """First answer (the check) is public, every later one is internal."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, host: str, port: int) -> list[str]:
        self.calls += 1
        return [PUBLIC] if self.calls == 1 else [INTERNAL]


class _Stream(httpcore.AsyncMockStream):
    def __init__(self, owner: RecordingBackend, buffer: list[bytes]) -> None:
        super().__init__(buffer)
        self.owner = owner

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.owner.written.append(buffer)

    async def start_tls(
        self, ssl_context: ssl.SSLContext, server_hostname: str | None = None, timeout: float | None = None
    ) -> httpcore.AsyncNetworkStream:
        self.owner.tls_server_names.append(server_hostname)
        return self


class RecordingBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, fail_first: int = 0) -> None:
        self.connected: list[tuple[str, int]] = []
        self.written: list[bytes] = []
        self.tls_server_names: list[str | None] = []
        self.fail_first = fail_first

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None, **_: Any) -> Any:
        self.connected.append((host, port))
        if len(self.connected) <= self.fail_first:
            raise httpcore.ConnectError("refused")
        return _Stream(self, [b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n"])

    async def connect_unix_socket(self, path: str, timeout: float | None = None, **_: Any) -> Any:
        raise AssertionError("unix socket")

    async def sleep(self, seconds: float) -> None:
        return None


def _install_backend(monkeypatch: pytest.MonkeyPatch, backend: RecordingBackend) -> None:
    monkeypatch.setattr(outbound.httpcore, "AnyIOBackend", lambda: backend)


# ---------------------------------------------------------------- HTTP


async def test_check_returns_the_vetted_addresses_in_a_stable_order(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(host: str, port: int) -> list[str]:
        return ["2606:2800:220:1:248:1893:25c8:1946", PUBLIC]

    monkeypatch.setattr(outbound, "_resolve", fake)
    addrs = await check_host("hooks.example.com", 443, allowed_hosts=[], block_private=True)
    assert addrs == [PUBLIC, "2606:2800:220:1:248:1893:25c8:1946"]
    assert await check_host("10.0.0.1", 80, allowed_hosts=[], block_private=False) is None  # nothing resolved


async def test_rebinding_dns_cannot_redirect_the_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    dns = RebindingDNS()
    monkeypatch.setattr(outbound, "_resolve", dns)
    backend = RecordingBackend()
    _install_backend(monkeypatch, backend)

    status = await post_json(
        "https://hooks.example.com/services/SECRET",
        {"a": 1},
        allowed_hosts=[],
        block_private=True,
        timeout=5.0,
    )

    assert status == 204
    assert dns.calls == 1  # resolved once, at the check
    assert backend.connected == [(PUBLIC, 443)]  # never the internal address
    assert INTERNAL not in [h for h, _ in backend.connected]
    # Name-based parts are untouched: Host header, SNI / certificate name.
    sent = b"".join(backend.written).decode("latin-1").lower()
    assert "host: hooks.example.com" in sent
    assert backend.tls_server_names == ["hooks.example.com"]


async def test_plain_http_keeps_the_host_header_with_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(outbound, "_resolve", RebindingDNS())
    backend = RecordingBackend()
    _install_backend(monkeypatch, backend)
    await post_json("http://hooks.example.com:8080/x", {}, allowed_hosts=[], block_private=True, timeout=5.0)
    assert backend.connected == [(PUBLIC, 8080)]
    assert "host: hooks.example.com:8080" in b"".join(backend.written).decode("latin-1").lower()
    assert backend.tls_server_names == []


async def test_internal_answer_at_check_time_is_still_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    async def internal(host: str, port: int) -> list[str]:
        return [INTERNAL]

    monkeypatch.setattr(outbound, "_resolve", internal)
    backend = RecordingBackend()
    _install_backend(monkeypatch, backend)
    with pytest.raises(OutboundBlocked):
        await post_json("https://x.example.com/", {}, allowed_hosts=[], block_private=True, timeout=5.0)
    assert backend.connected == []


async def test_falls_back_to_the_next_vetted_address(monkeypatch: pytest.MonkeyPatch) -> None:
    async def two(host: str, port: int) -> list[str]:
        return [PUBLIC, "93.184.215.15"]

    monkeypatch.setattr(outbound, "_resolve", two)
    backend = RecordingBackend(fail_first=1)
    _install_backend(monkeypatch, backend)
    await post_json("https://x.example.com/", {}, allowed_hosts=[], block_private=True, timeout=5.0)
    assert [h for h, _ in backend.connected] == [PUBLIC, "93.184.215.15"]


async def test_pinned_backend_refuses_another_host() -> None:
    transport = PinnedTransport("hooks.example.com", [PUBLIC], backend=RecordingBackend())
    async with httpx.AsyncClient(transport=transport) as client:
        # A request for a different origin must not be connected to the pinned address.
        with pytest.raises(httpx.ConnectError):
            await client.get("http://other.example.com/")


async def test_no_pinning_when_private_blocking_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: Any, **k: Any) -> None:
        raise AssertionError("pinned transport used")

    monkeypatch.setattr(outbound, "PinnedTransport", boom)
    with respx.mock() as mock:
        route = mock.post("http://10.0.0.1/x").mock(return_value=httpx.Response(200))
        await post_json("http://10.0.0.1/x", {}, allowed_hosts=[], block_private=False, timeout=5.0)
    assert route.call_count == 1


async def test_environment_proxy_is_respected_and_not_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("NO_PROXY", "skip.example.com")
    assert uses_env_proxy("https://hooks.example.com/x")
    assert not uses_env_proxy("https://skip.example.com/x")
    assert not uses_env_proxy("http://hooks.example.com/x")  # only the https proxy is set

    async def fake(host: str, port: int) -> list[str]:
        return [PUBLIC]

    monkeypatch.setattr(outbound, "_resolve", fake)

    def boom(*a: Any, **k: Any) -> None:
        raise AssertionError("pinned transport used behind a proxy")

    monkeypatch.setattr(outbound, "PinnedTransport", boom)
    with respx.mock() as mock:
        route = mock.post("https://hooks.example.com/x").mock(return_value=httpx.Response(200))
        await post_json("https://hooks.example.com/x", {}, allowed_hosts=[], block_private=True, timeout=5.0)
    assert route.call_count == 1


async def test_real_tcp_goes_to_the_pinned_address_with_the_original_host_header() -> None:
    """No fake backend: a loopback server receives a request for a name that cannot be resolved."""
    seen: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        seen.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        transport = PinnedTransport("hook.invalid", ["127.0.0.1"])
        async with httpx.AsyncClient(transport=transport) as client:
            resp = await client.post(f"http://hook.invalid:{port}/path", json={"k": 1})
        assert resp.status_code == 200
    finally:
        server.close()
        await server.wait_closed()
    assert f"host: hook.invalid:{port}".encode() in seen[0].lower()


# ---------------------------------------------------------------- delivery errors are classified for the outbox


@pytest.mark.parametrize(
    ("code", "retryable"),
    [(429, True), (408, True), (500, True), (503, True), (400, False), (404, False), (401, False)],
)
async def test_http_status_retryability(code: int, retryable: bool) -> None:
    with respx.mock() as mock:
        mock.post("https://hooks.example.com/x").mock(
            return_value=httpx.Response(code, headers={"retry-after": "120"})
        )
        with pytest.raises(DeliveryError) as ei:
            await post_json(
                "https://hooks.example.com/x", {}, allowed_hosts=[], block_private=True, timeout=5.0
            )
    assert ei.value.retryable is retryable
    assert ei.value.retry_after == (120.0 if code in (429, 503) else None)


async def test_timeout_is_retryable() -> None:
    with respx.mock() as mock:
        mock.post("https://hooks.example.com/x").mock(side_effect=httpx.ConnectTimeout("t"))
        with pytest.raises(DeliveryError) as ei:
            await post_json(
                "https://hooks.example.com/x", {}, allowed_hosts=[], block_private=True, timeout=5.0
            )
    assert ei.value.retryable


# ---------------------------------------------------------------- SMTP


class FakeSmtpServer:
    """Just enough SMTP for smtplib: optionally advertises STARTTLS (and then stops answering)."""

    def __init__(self, starttls: bool = False) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.starttls = starttls
        self.messages: list[str] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        with conn:
            f = conn.makefile("rwb")
            f.write(b"220 fake ESMTP\r\n")
            f.flush()
            data = False
            body: list[str] = []
            while True:
                line = f.readline()
                if not line:
                    return
                text = line.decode("latin-1")
                if data:
                    if text == ".\r\n":
                        data = False
                        self.messages.append("".join(body))
                        f.write(b"250 queued\r\n")
                    else:
                        body.append(text)
                    f.flush()
                    continue
                cmd = text[:4].upper()
                if cmd == "EHLO":
                    f.write(b"250-fake\r\n250 STARTTLS\r\n" if self.starttls else b"250 fake\r\n")
                elif cmd == "STAR":
                    f.write(b"220 go ahead\r\n")
                elif cmd in ("MAIL", "RCPT", "RSET", "NOOP"):
                    f.write(b"250 ok\r\n")
                elif cmd == "DATA":
                    data = True
                    f.write(b"354 go\r\n")
                elif cmd == "QUIT":
                    f.write(b"221 bye\r\n")
                    f.flush()
                    return
                else:
                    f.write(b"250 ok\r\n")
                f.flush()

    def close(self) -> None:
        self.sock.close()


def _cfg(host: str, port: int, **kw: Any) -> EmailChannelConfig:
    base: dict[str, Any] = {
        "host": host,
        "port": port,
        "from_addr": "tokiwa@lab.example",
        "to_addrs": ["soc@lab.example"],
        "starttls": False,
        "ssl": False,
        "timeout_seconds": 5,
    }
    base.update(kw)
    return EmailChannelConfig.model_validate(base)


def _n() -> Notification:
    return Notification(kind="action", title="t", text="body", severity=Severity.HIGH)


async def test_smtp_connects_to_the_pinned_address() -> None:
    """Real smtplib, real socket: the host name cannot be resolved, only the pinned address works."""
    server = FakeSmtpServer()
    try:
        cfg = _cfg("mail.invalid", server.port)
        await asyncio.to_thread(_send_email_sync, cfg, email_message(_n(), cfg), None, [INTERNAL])
    finally:
        server.close()
    assert server.messages and "body" in server.messages[0]


class _RecordingContext:
    def __init__(self) -> None:
        self.server_hostnames: list[str | None] = []

    def wrap_socket(self, sock: socket.socket, server_hostname: str | None = None, **_: Any) -> Any:
        self.server_hostnames.append(server_hostname)
        raise ssl.SSLError("stop here")


async def test_smtp_starttls_verifies_against_the_original_host_name(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _RecordingContext()
    monkeypatch.setattr(channels.ssl, "create_default_context", lambda *a, **k: ctx)
    server = FakeSmtpServer(starttls=True)
    try:
        cfg = _cfg("mail.invalid", server.port, starttls=True)
        with pytest.raises(ssl.SSLError):
            await asyncio.to_thread(_send_email_sync, cfg, email_message(_n(), cfg), None, [INTERNAL])
    finally:
        server.close()
    assert ctx.server_hostnames == ["mail.invalid"]


async def test_smtps_verifies_against_the_original_host_name(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _RecordingContext()
    monkeypatch.setattr(channels.ssl, "create_default_context", lambda *a, **k: ctx)
    server = FakeSmtpServer()
    try:
        cfg = _cfg("mail.invalid", server.port, ssl=True, starttls=False)
        with pytest.raises(ssl.SSLError):
            await asyncio.to_thread(_send_email_sync, cfg, email_message(_n(), cfg), None, [INTERNAL])
    finally:
        server.close()
    assert ctx.server_hostnames == ["mail.invalid"]


async def test_deliver_email_connects_to_the_checked_address_not_a_new_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dns = RebindingDNS()
    monkeypatch.setattr(outbound, "_resolve", dns)
    targets: list[tuple[Any, ...]] = []

    def refuse(address: tuple[str, int], *a: Any, **k: Any) -> socket.socket:
        targets.append(address)
        raise ConnectionRefusedError

    monkeypatch.setattr(channels.socket, "create_connection", refuse)
    settings = NotifySettings(smtp_block_private=True)
    cfg = {
        "host": "mail.example.com",
        "port": 25,
        "from_addr": "tokiwa@lab.example",
        "to_addrs": ["soc@lab.example"],
        "starttls": False,
    }
    with pytest.raises(DeliveryError, match="SMTP connection failed") as ei:
        await deliver(ChannelKind.EMAIL, cfg, _n(), settings)
    assert ei.value.retryable
    assert targets == [(PUBLIC, 25)]
    assert dns.calls == 1


async def test_smtp_internal_host_is_refused_before_any_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    async def internal(host: str, port: int) -> list[str]:
        return [INTERNAL]

    monkeypatch.setattr(outbound, "_resolve", internal)

    def refuse(*a: Any, **k: Any) -> None:
        raise AssertionError("connected")

    monkeypatch.setattr(channels.socket, "create_connection", refuse)
    cfg = {"host": "mail.example.com", "from_addr": "a@b.c", "to_addrs": ["d@e.f"]}
    with pytest.raises(DeliveryError, match="destination refused"):
        await deliver(ChannelKind.EMAIL, cfg, _n(), NotifySettings(smtp_block_private=True))


def test_defaults_keep_blocking_private_destinations() -> None:
    assert NotifySettings().block_private_destinations is True
