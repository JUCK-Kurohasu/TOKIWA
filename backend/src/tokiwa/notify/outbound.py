"""Outbound HTTP for notification channels and the ``webhook`` response executor, with an SSRF guard.

Why a guard: webhook URLs are configured by admins, but TOKIWA sits next to internal services (lab apps,
the Gate, cloud metadata endpoints). A mistyped or malicious URL must not turn the server into a proxy into
private networks. The guard checks scheme, an optional host allow-list, and (optionally) that every address
the host resolves to is publicly routable. Redirects are never followed (a public host could otherwise
bounce the request to a private one).

DNS rebinding (#103 / #230): the address that passed the check is the address that gets connected to. The
check resolves the name once, :func:`check_url` / :func:`check_host` return the vetted addresses, and the
connection is made to exactly those (an httpcore network backend for HTTP, a socket override for SMTP). The HTTP
``Host`` header, the TLS SNI and the certificate verification still use the original host name, so the
destination keeps working the same way - only the second, unchecked DNS lookup is gone. Not applied when no
resolution was done (``block_private`` off: nothing to bypass) or when an environment proxy (``HTTPS_PROXY``)
carries the request: the proxy connects and resolves, not TOKIWA, and that proxy is the egress policy point.

Error messages raised from here are safe to show in the API: they never contain the URL path/query (Slack /
Discord webhook URLs embed their secret in the path).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import urllib.request
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx

log = logging.getLogger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class OutboundBlocked(Exception):
    """The destination was refused by policy (scheme / allow-list / private address)."""


class DeliveryError(Exception):
    """Delivery failed (transport error or non-2xx). The message is safe to display.

    ``retryable`` tells the notification outbox whether trying again can help (429 / 408 / 5xx / timeouts / connection
    errors: yes; a refused destination, an invalid channel, 401 / 404 ...: no). ``retry_after`` is the server's
    ``Retry-After`` in seconds, when it sent one.
    """

    def __init__(self, message: str, *, retryable: bool = True, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.retry_after = retry_after


def host_allowed(host: str, allowed_hosts: list[str]) -> bool:
    """``example.com`` matches exactly; ``.example.com`` matches the domain and any subdomain."""
    if not allowed_hosts:
        return True
    h = host.lower().rstrip(".")
    for entry in allowed_hosts:
        e = entry.strip().lower().rstrip(".")
        if not e:
            continue
        if e.startswith("."):
            if h == e[1:] or h.endswith(e):
                return True
        elif h == e:
            return True
    return False


def is_public_address(ip: IPAddress) -> bool:
    """True only for globally routable unicast addresses (handles IPv4-mapped IPv6)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_global) and not ip.is_multicast


async def _resolve(host: str, port: int) -> list[str]:
    """Resolve a hostname to addresses. Tests monkeypatch this (no DNS / network in tests)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def safe_url_label(url: str) -> str:
    """``scheme://host[:port]`` only - for logs and error messages (never the secret-bearing path)."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or "?"
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return "<invalid url>"
    return f"{parts.scheme}://{host}{port}"


async def check_url(url: str, *, allowed_hosts: list[str], block_private: bool) -> list[str] | None:
    """Raise :class:`OutboundBlocked` unless ``url`` is an acceptable outbound destination.

    Returns the vetted addresses to connect to (see :func:`check_host`).
    """
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise OutboundBlocked("invalid URL") from exc
    if parts.scheme not in ("http", "https"):
        raise OutboundBlocked("URL scheme must be http or https")
    host = parts.hostname
    if not host:
        raise OutboundBlocked("URL has no host")
    return await check_host(
        host,
        port or (443 if parts.scheme == "https" else 80),
        allowed_hosts=allowed_hosts,
        block_private=block_private,
    )


async def check_host(
    host: str, port: int, *, allowed_hosts: list[str], block_private: bool
) -> list[str] | None:
    """Host part of :func:`check_url` (also used for SMTP hosts, audit #118).

    Returns the addresses that passed the public-address check - the caller must connect to one of *these* (#103:
    resolving again at connect time would let a DNS answer that changed in between reach an internal address).
    ``None`` when nothing was resolved (``block_private`` off): there is no vetted address to pin to.
    """
    host = host.strip("[]")
    if not host_allowed(host, allowed_hosts):
        raise OutboundBlocked(f"host {host!r} is not in the allowed host list")
    if not block_private:
        return None
    try:
        literal: IPAddress | None = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    addrs: list[IPAddress]
    if literal is not None:
        addrs = [literal]
    else:
        try:
            resolved = await _resolve(host, port)
        except OSError as exc:
            raise OutboundBlocked(f"cannot resolve host {host!r}") from exc
        addrs = []
        for raw in resolved:
            try:
                addrs.append(ipaddress.ip_address(raw.split("%", 1)[0]))
            except ValueError:
                continue
    if not addrs:
        raise OutboundBlocked(f"host {host!r} did not resolve to any address")
    for addr in addrs:
        if not is_public_address(addr):
            raise OutboundBlocked(f"host {host!r} resolves to non-public address {addr}")
    # IPv4 first (stable order otherwise), duplicates removed: the connect code tries them one after the other.
    ordered = sorted(dict.fromkeys(addrs), key=lambda a: (a.version, int(a)))
    return [str(a) for a in ordered]


# ---------------------------------------------------------------- pinned connections


def _norm_host(host: str) -> str:
    """Comparable form of a host name (httpx hands httpcore the IDNA / punycode form of an international name)."""
    h = host.strip("[]").lower().rstrip(".")
    try:
        return h.encode("idna").decode("ascii")
    except UnicodeError:
        return h


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    """httpcore network backend that connects to the vetted addresses whatever name it is asked for.

    The pool still keys connections, the ``Host`` header and the TLS server name on the URL's host name (httpcore
    passes ``origin.host`` as ``server_hostname`` unless a ``sni_hostname`` extension is set), so SNI and certificate
    verification are against the original name while the TCP connection goes to the address that was checked.
    A request for any other host is refused rather than connected to the wrong address.
    """

    def __init__(
        self, host: str, addrs: Iterable[str], inner: httpcore.AsyncNetworkBackend | None = None
    ) -> None:
        self._host = _norm_host(host)
        self._addrs = list(addrs)
        if not self._addrs:
            raise ValueError("no addresses to pin to")
        if inner is None:
            inner = httpcore.AnyIOBackend()  # asyncio (what httpx's default backend picks under asyncio)
        self._inner = inner

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        if _norm_host(host) != self._host:
            raise httpcore.ConnectError("pinned connection used for another host")
        last: Exception | None = None
        for ip in self._addrs:
            try:
                return await self._inner.connect_tcp(
                    ip, port, timeout=timeout, local_address=local_address, socket_options=socket_options
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
        assert last is not None
        raise last

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> Any:
        raise httpcore.ConnectError("unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    """httpx transport whose TCP connections go to ``addrs`` (the addresses :func:`check_host` vetted).

    TODO(verify): httpx 0.28 has no public ``network_backend`` argument, so the pool it builds is replaced by one with
    the pinning backend (``_pool``). If a future httpx renames it this fails loudly (AttributeError) instead of
    connecting unpinned; tests/notify/test_notify_pinning.py exercises the real stack.
    """

    def __init__(
        self, host: str, addrs: Iterable[str], *, backend: httpcore.AsyncNetworkBackend | None = None
    ) -> None:
        super().__init__(retries=0)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(),
            http1=True,
            http2=False,
            network_backend=_PinnedBackend(host, addrs, backend),
        )


def uses_env_proxy(url: str) -> bool:
    """True when ``HTTP(S)_PROXY`` / ``ALL_PROXY`` (and not ``NO_PROXY``) would route a request to ``url`` via a proxy.

    httpx reads these when the client is created without an explicit transport. TODO(verify): same decision as
    httpx's own ``trust_env`` proxy lookup for exotic ``NO_PROXY`` patterns (it uses ``urllib.request`` too).
    """
    try:
        host = urlsplit(url).hostname or ""
        scheme = urlsplit(url).scheme
    except ValueError:
        return False
    proxies = urllib.request.getproxies()
    if not (proxies.get(scheme) or proxies.get("all")):
        return False
    return not urllib.request.proxy_bypass(host)


def _retry_after_seconds(resp: httpx.Response) -> float | None:
    raw = resp.headers.get("retry-after")
    if raw is None:
        return None
    try:
        return max(0.0, min(float(raw.strip()), 3600.0))  # delta-seconds form only; an HTTP date is ignored
    except ValueError:
        return None


async def post_json(
    url: str,
    payload: dict[str, Any],
    *,
    allowed_hosts: list[str],
    block_private: bool,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> int:
    """POST JSON after the SSRF check. Returns the HTTP status; raises OutboundBlocked / DeliveryError."""
    addrs = await check_url(url, allowed_hosts=allowed_hosts, block_private=block_private)
    transport: httpx.AsyncBaseTransport | None = None
    if addrs and not uses_env_proxy(url):
        # #103: connect to the address that was checked, not to whatever the name resolves to now.
        transport = PinnedTransport(urlsplit(url).hostname or "", addrs)
    try:
        async with httpx.AsyncClient(transport=transport, timeout=timeout, follow_redirects=False) as client:
            resp = await client.post(url, json=payload, headers=headers or {})
    except httpx.HTTPError as exc:
        # httpx messages may include the full URL (with its secret path): report the type only.
        log.warning("outbound POST to %s failed: %s", safe_url_label(url), type(exc).__name__)
        raise DeliveryError(f"request failed: {type(exc).__name__}") from None
    if not 200 <= resp.status_code < 300:
        log.warning("outbound POST to %s returned HTTP %s", safe_url_label(url), resp.status_code)
        code = resp.status_code
        raise DeliveryError(
            f"HTTP {code}",
            retryable=code in (408, 425, 429) or code >= 500,
            retry_after=_retry_after_seconds(resp) if code in (429, 503) else None,
        )
    return resp.status_code
