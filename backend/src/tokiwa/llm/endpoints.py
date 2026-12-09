"""Validation of LLM endpoint URLs set at runtime (UI / ``PUT /llm/config``). OWNER: llm module.

Why (audit #98): the stored API key is sent to whatever ``*_base_url`` says. An admin session (or a CSRF / XSS /
insider path to one) could point the base URL at its own host or at an internal address and run the connection test:
the key leaves in a header, over plain HTTP if allowed, and the error text doubles as an internal reachability probe.

Rules for runtime-set URLs (static env / YAML values are the operator's and are not restricted here):

- ``https://`` only; ``http://`` is accepted for loopback hosts (``localhost``, 127.0.0.0/8, ``::1``) so a local
  Ollama / vLLM still works from the UI. Other plain-HTTP endpoints (e.g. ``http://ollama:11434/v1`` inside a
  compose network) must be set through env / YAML.
- link-local (169.254.0.0/16, fe80::/10 - cloud metadata lives there), unspecified (0.0.0.0/8, ``::``), multicast,
  broadcast and known metadata endpoints are refused, including numeric spellings that resolvers accept
  (``2852039166``, ``0xa9.0xfe.0xa9.0xfe``, ``::ffff:169.254.169.254``).

Names (audit #228): a hostname is also resolved - when the URL is saved (:func:`check_resolved`, called from
``tokiwa.llm.settings.update_config``) and again before the gateway uses a runtime-set endpoint (a cached check in
``LLMGateway``) - and refused if any returned address is link-local / metadata / unspecified / multicast / broadcast (the
numeric rules above, same :func:`_forbidden_ip`) or, for a name that is not itself a loopback spelling, loopback.
Private RFC 1918 / ULA addresses are *allowed* for names exactly as they are for numeric URLs (a LAN inference server
behind ``https://llm.corp.example``); tighten :func:`forbidden_resolved_reason` if you want them refused too.

TODO(verify): DNS rebinding is not closed. The check resolves, the HTTP client resolves again at connect time, and a
name with a short TTL can answer differently the second time. Closing it means connecting to the checked address
(a custom ``http_client`` / transport on the anthropic SDK and on httpx for openai_compat, with SNI / Host kept as the
name) - to be done inside ``tokiwa.llm.gateway`` only (AGENTS.md section 2-4). Until then the key binding in
``tokiwa.llm.settings`` and the https requirement are what limit the damage. Where to adjust: :data:`METADATA_HOSTS`,
:data:`METADATA_IPS`, :data:`LOOPBACK_NAMES`, :func:`forbidden_resolved_reason`.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

LOOPBACK_NAMES: frozenset[str] = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})
METADATA_HOSTS: frozenset[str] = frozenset(
    {"metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal"}
)
METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS / GCP / Azure / OCI (also covered by link-local)
        ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDS over IPv6 (a ULA, not link-local)
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud
    }
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _parse_ip(host: str) -> IPAddress | None:
    """The address a resolver would use for a numeric host, including legacy IPv4 spellings."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if host and all(c in "0123456789abcdefxABCDEFX." for c in host) and any(c.isdigit() for c in host):
        try:
            # inet_aton accepts what getaddrinfo accepts: 2852039166, 0251.0376.0251.0376, 0xa9fea9fe, 169.254.43518
            return ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            return None
    return None


def _forbidden_ip(ip: IPAddress) -> str | None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _forbidden_ip(ip.ipv4_mapped)
    if ip in METADATA_IPS:
        return "cloud metadata address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_unspecified or (
        isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("0.0.0.0/8")
    ):
        return "unspecified address"
    if ip.is_multicast:
        return "multicast address"
    if isinstance(ip, ipaddress.IPv4Address) and ip == ipaddress.IPv4Address("255.255.255.255"):
        return "broadcast address"
    return None


def is_loopback_host(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    ip = _parse_ip(host)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip is not None and ip.is_loopback


def validate_runtime_base_url(url: str) -> str:
    """Return the normalized URL (no trailing slash) or raise ``ValueError`` with the reason."""
    value = url.strip()
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("must start with https:// (http:// only for localhost)")
    try:
        host = (parts.hostname or "").rstrip(".").lower()
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise ValueError(f"malformed URL: {exc}") from None
    if not host:
        raise ValueError("URL has no host")
    if host in METADATA_HOSTS:
        raise ValueError("cloud metadata endpoints are not allowed")
    ip = _parse_ip(host)
    if ip is not None:
        reason = _forbidden_ip(ip)
        if reason:
            raise ValueError(f"{reason} is not allowed as an LLM endpoint")
    if scheme == "http" and not is_loopback_host(host):
        raise ValueError(
            "plain http:// is only allowed for localhost; use https://, or set this endpoint in the environment / "
            "tokiwa.yaml instead of the UI"
        )
    return value.rstrip("/")


class EndpointResolutionError(ValueError):
    """The endpoint's host name resolves to an address that is not allowed (or does not resolve at all)."""


def _resolve(host: str) -> list[IPAddress]:
    """Blocking name resolution (``getaddrinfo``): every address the name maps to. Tests replace this function."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    out: list[IPAddress] = []
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]  # drop an IPv6 zone id
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
    return out


def forbidden_resolved_reason(host: str, ips: list[IPAddress]) -> str | None:
    """Why a name that resolved to ``ips`` must not be used as an LLM endpoint (None = fine)."""
    loopback_name = is_loopback_host(host)
    for ip in ips:
        reason = _forbidden_ip(ip)
        if reason:
            return reason
        mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
        if (mapped or ip).is_loopback and not loopback_name:
            return "loopback address"
    return None


def check_resolved_blocking(url: str, *, require_resolvable: bool = True) -> None:
    """Resolve the URL's host name and raise :class:`EndpointResolutionError` for a forbidden answer.

    Numeric hosts were fully judged by :func:`validate_runtime_base_url`, so they are skipped. ``require_resolvable``
    False (the pre-call check) lets an unresolvable name through: the HTTP client fails by itself, and a DNS outage
    must not be reported as a security refusal.
    """
    host = (urlsplit(url.strip()).hostname or "").rstrip(".").lower()
    if not host or _parse_ip(host) is not None:
        return
    try:
        ips = _resolve(host)
    except OSError as exc:
        if require_resolvable:
            raise EndpointResolutionError(
                f"the host name {host!r} does not resolve ({type(exc).__name__}); check the spelling and DNS"
            ) from None
        return
    reason = forbidden_resolved_reason(host, ips)
    if reason:
        # The address is not echoed: this text reaches the API response, and an internal address is what a probing
        # admin session wants to learn.
        raise EndpointResolutionError(f"the host name {host!r} resolves to a {reason}, which is not allowed")


async def check_resolved(url: str, *, require_resolvable: bool = True) -> None:
    """:func:`check_resolved_blocking` off the event loop (``getaddrinfo`` blocks)."""
    await asyncio.to_thread(check_resolved_blocking, url, require_resolvable=require_resolvable)
