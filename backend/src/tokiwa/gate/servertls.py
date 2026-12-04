"""TLS settings for the Gate's connection to the TOKIWA server (audit #139).

The Gate builds its server client with ``trust_env=False`` (never through ``HTTP(S)_PROXY`` from the environment),
and httpx then does not read ``SSL_CERT_FILE`` / ``SSL_CERT_DIR`` either. A server behind a private or
self-signed CA therefore needs the CA named explicitly - without this the only way to connect was ``http://``.

The context is built here, not passed as ``verify=<path>`` / ``cert=...`` strings: httpx 0.28 deprecates those.
"""

from __future__ import annotations

import ipaddress
import logging
import ssl
from urllib.parse import urlsplit

import certifi

from tokiwa.config import ConfigError, GateSettings, strict_config_enabled

log = logging.getLogger(__name__)


def server_tls(settings: GateSettings) -> ssl.SSLContext | bool:
    """What to pass as ``verify=`` for the server client.

    - default: ``True`` (httpx's own context: the certifi public CA list);
    - ``server_ca_file`` / ``server_client_cert``: an explicit context. A CA file *replaces* the public list: a
      certificate issued by any other CA is refused, so a private deployment is not exposed to every public CA;
    - ``verify_tls=false``: ``False`` (no certificate checking; logged loudly).

    Raises :class:`ConfigError` when a named file is missing or unusable: silently falling back to the public CA
    list (or to no client certificate) would only show up later as a connection error with a misleading cause.
    """
    if settings.server_client_key is not None and settings.server_client_cert is None:
        raise ConfigError("gate.server_client_key is set without gate.server_client_cert")
    if not settings.verify_tls:
        log.warning(
            "gate: gate.verify_tls is off: the server's TLS certificate is NOT checked, so anyone on the path "
            "can answer as the TOKIWA server (policy, API token). Use gate.server_ca_file instead"
        )
        if settings.server_ca_file is not None:
            log.warning("gate: gate.server_ca_file is ignored because gate.verify_tls is off")
        return False
    if settings.server_ca_file is None and settings.server_client_cert is None:
        return True
    try:
        # No CA file: keep httpx's default trust (certifi), only add the client certificate.
        ctx = ssl.create_default_context(cafile=str(settings.server_ca_file or certifi.where()))
        if settings.server_client_cert is not None:
            ctx.load_cert_chain(
                certfile=str(settings.server_client_cert),
                keyfile=str(settings.server_client_key) if settings.server_client_key else None,
            )
    except (OSError, ssl.SSLError) as exc:
        # Names the file, never its content (a key file is secret).
        raise ConfigError(f"gate TLS settings are unusable: {type(exc).__name__}: {exc}") from exc
    return ctx


def is_loopback_host(host: str | None) -> bool:
    """``localhost`` / ``*.localhost`` / a loopback IP literal. No DNS lookup: a name that merely resolves to a
    loopback address today (``tokiwa`` in a hosts file) is not trusted to stay there."""
    if not host:
        return False
    h = host.strip("[]").rstrip(".").lower()
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def server_path_problems(settings: GateSettings) -> list[str]:
    """Why the Gate -> server path is unprotected, empty when it is fine (or declared private)."""
    if settings.allow_insecure_server:
        return []
    parts = urlsplit(settings.server_url)
    if is_loopback_host(parts.hostname):
        return []
    if parts.scheme.lower() == "http":
        return [
            f"gate.server_url points to {parts.hostname} over plain HTTP (not loopback): the API token "
            "is sent in the clear and anyone on the path can answer as the TOKIWA server - the policy it serves "
            "decides what the protected site returns (blocks, decoys, injected HTML). Use https:// "
            "(gate.server_ca_file for a private CA) or, when the path is private (compose network, VPN), set "
            "gate.allow_insecure_server"
        ]
    if parts.scheme.lower() == "https" and not settings.verify_tls:
        return [
            "gate.verify_tls is off for a non-loopback server: the connection is encrypted but the server is not "
            "authenticated. Use gate.server_ca_file, or set gate.allow_insecure_server to accept this"
        ]
    return []


def check_server_path(settings: GateSettings) -> None:
    """Startup check: warn (audit #139); under ``TOKIWA_STRICT_CONFIG=1`` refuse, like ``gate.trusted_proxies``."""
    problems = server_path_problems(settings)
    for problem in problems:
        log.warning("gate config: %s", problem)
    if problems and strict_config_enabled():
        raise ConfigError("; ".join(problems) + " (TOKIWA_STRICT_CONFIG is set)")
    if settings.allow_insecure_server and urlsplit(settings.server_url).scheme.lower() == "http":
        log.info("gate: server_url is plain HTTP; gate.allow_insecure_server is set")
