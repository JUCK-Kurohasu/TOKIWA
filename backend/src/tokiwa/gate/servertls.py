"""TLS settings for the Gate's connection to the TOKIWA server (audit #139).

The Gate builds its server client with ``trust_env=False`` (never through ``HTTP(S)_PROXY`` from the environment),
and httpx then does not read ``SSL_CERT_FILE`` / ``SSL_CERT_DIR`` either. A server behind a private or
self-signed CA therefore needs the CA named explicitly - without this the only way to connect was ``http://``.

The context is built here, not passed as ``verify=<path>`` / ``cert=...`` strings: httpx 0.28 deprecates those.
"""

from __future__ import annotations

import logging
import ssl

import certifi

from tokiwa.config import ConfigError, GateSettings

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
