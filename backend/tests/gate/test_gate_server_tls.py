"""Audit #139: the Gate can verify the TOKIWA server against a private CA, and says clearly when it cannot.

Real TLS handshakes (a per-test CA, ``cryptography``) - ``httpx.MockTransport`` skips TLS and would pass either way.
"""

from __future__ import annotations

import ssl
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from tls_helpers import make_ca, tls_server

from tokiwa.config import ConfigError, GateSettings
from tokiwa.gate.cli import resolve_settings
from tokiwa.gate.policy import PolicyManager
from tokiwa.gate.servertls import server_tls
from tokiwa.schemas.response import GatePolicy
from tokiwa.util import utcnow


def _policy_app() -> Starlette:
    async def policy(request: Request) -> JSONResponse:
        peer_cert = request.scope.get("extensions", {}).get("tls", {})
        body = GatePolicy(version="v-tls", generated_at=utcnow(), blocked=["198.51.100.7"]).model_dump(
            mode="json"
        )
        return JSONResponse(body, headers={"x-client-cert": "yes" if peer_cert else "no"})

    return Starlette(routes=[Route("/api/v1/gate/policy", policy)])


def _manager(url: str, settings: GateSettings) -> PolicyManager:
    client = httpx.AsyncClient(timeout=5.0, trust_env=False, verify=server_tls(settings))
    return PolicyManager(client, url, "tkw_x", refresh_seconds=1.0)


async def test_private_ca_verifies_and_other_trust_fails(tmp_path: Path) -> None:
    ca = make_ca(tmp_path)
    cert, key = ca.issue(tmp_path, "server")
    async with tls_server(cert, key, app=_policy_app()) as url:
        ok = _manager(url, GateSettings(server_ca_file=ca.pem))
        assert await ok.refresh() is True, ok.last_error
        assert ok.current.version == "v-tls"

        # Default trust (public CAs): the private CA is unknown -> refused, and the Gate keeps going without a policy.
        default = _manager(url, GateSettings())
        assert await default.refresh() is False
        assert default.last_error is not None and "CERTIFICATE_VERIFY_FAILED" in default.last_error
        assert default.current.version is None

        # A different CA file is refused even though it is "a CA file": the certificate is not issued by it.
        other = make_ca(tmp_path, "other-ca")
        wrong = _manager(url, GateSettings(server_ca_file=other.pem))
        assert await wrong.refresh() is False
        assert wrong.last_error is not None and "CERTIFICATE_VERIFY_FAILED" in wrong.last_error

        # Explicitly off: accepted (and logged loudly, see below).
        off = _manager(url, GateSettings(verify_tls=False))
        assert await off.refresh() is True


async def test_client_certificate_reaches_the_handshake(tmp_path: Path) -> None:
    ca = make_ca(tmp_path)
    cert, key = ca.issue(tmp_path, "server")
    client_cert, client_key = ca.issue(tmp_path, "gate-1", client=True)
    async with tls_server(cert, key, client_ca=ca.pem, app=_policy_app()) as url:
        without = _manager(url, GateSettings(server_ca_file=ca.pem))
        assert await without.refresh() is False  # the server demands a client certificate
        assert without.last_error is not None

        with_cert = _manager(
            url,
            GateSettings(server_ca_file=ca.pem, server_client_cert=client_cert, server_client_key=client_key),
        )
        assert await with_cert.refresh() is True, with_cert.last_error

        # Certificate and key in one PEM file, as many tools produce.
        bundle = tmp_path / "bundle.pem"
        bundle.write_bytes(client_cert.read_bytes() + client_key.read_bytes())
        one_file = _manager(url, GateSettings(server_ca_file=ca.pem, server_client_cert=bundle))
        assert await one_file.refresh() is True, one_file.last_error


def test_default_settings_leave_httpx_alone() -> None:
    assert server_tls(GateSettings()) is True
    assert GateSettings().verify_tls is True


def test_verify_off_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="tokiwa.gate.servertls"):
        assert server_tls(GateSettings(verify_tls=False)) is False
    assert "NOT checked" in caplog.text


def test_unusable_tls_files_refuse_to_start(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="unusable"):
        server_tls(GateSettings(server_ca_file=tmp_path / "missing.pem"))
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate", encoding="utf-8")
    with pytest.raises(ConfigError, match="unusable"):
        server_tls(GateSettings(server_ca_file=junk))
    ca = make_ca(tmp_path)
    with pytest.raises(ConfigError, match="server_client_cert"):
        server_tls(GateSettings(server_ca_file=ca.pem, server_client_key=tmp_path / "k.pem"))
    with pytest.raises(ConfigError, match="unusable"):
        server_tls(GateSettings(server_ca_file=ca.pem, server_client_cert=junk))


def test_ca_file_replaces_the_public_list(tmp_path: Path) -> None:
    ca = make_ca(tmp_path)
    ctx = server_tls(GateSettings(server_ca_file=ca.pem))
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    assert len(ctx.get_ca_certs()) == 1  # only ours, not certifi's ~150


def test_cli_flags_reach_the_settings(tmp_path: Path) -> None:
    s = resolve_settings(
        GateSettings(),
        verify_tls=False,
        server_ca_file=tmp_path / "ca.pem",
        server_client_cert=tmp_path / "c.pem",
        server_client_key=tmp_path / "c.key",
    )
    assert s.verify_tls is False
    assert s.server_ca_file == tmp_path / "ca.pem"
    assert s.server_client_cert == tmp_path / "c.pem" and s.server_client_key == tmp_path / "c.key"
    untouched = resolve_settings(GateSettings(verify_tls=False))
    assert untouched.verify_tls is False  # no flag: the configured value stays


# ------------------------------------------------------------------ plain http:// to a non-loopback server (#139)


@pytest.mark.parametrize(
    ("url", "loopback"),
    [
        ("http://127.0.0.1:8788", True),
        ("http://localhost:8788", True),
        ("http://tokiwa.localhost", True),
        ("http://[::1]:8788", True),
        ("http://127.1.2.3", True),
        ("http://tokiwa:8788", False),  # a compose / DNS name is not loopback, whatever it resolves to
        ("http://10.0.0.5:8788", False),
        ("http://localhost.example.com", False),
        ("http://127.0.0.1.example.com", False),
        ("http://soc.example.com", False),
    ],
)
def test_loopback_means_literal_loopback(url: str, loopback: bool) -> None:
    from tokiwa.gate.servertls import server_path_problems

    assert (server_path_problems(GateSettings(server_url=url)) == []) is loopback


def test_plain_http_is_warned_about_not_refused(caplog: pytest.LogCaptureFixture) -> None:
    from tokiwa.gate.servertls import check_server_path

    with caplog.at_level("WARNING", logger="tokiwa.gate.servertls"):
        check_server_path(GateSettings(server_url="http://soc.example.com:8788"))
    assert "plain HTTP" in caplog.text and "soc.example.com" in caplog.text
    assert "tkw_" not in caplog.text


def test_strict_config_refuses_plain_http(monkeypatch: pytest.MonkeyPatch) -> None:
    from tokiwa.gate.servertls import check_server_path

    monkeypatch.setenv("TOKIWA_STRICT_CONFIG", "1")
    with pytest.raises(ConfigError, match="plain HTTP"):
        check_server_path(GateSettings(server_url="http://soc.example.com:8788"))
    with pytest.raises(ConfigError, match="verify_tls"):
        check_server_path(GateSettings(server_url="https://soc.example.com", verify_tls=False))
    # Fine under strict: loopback, https with verification, and an explicit "this path is private".
    check_server_path(GateSettings(server_url="http://127.0.0.1:8788"))
    check_server_path(GateSettings(server_url="https://soc.example.com"))
    check_server_path(GateSettings(server_url="http://tokiwa:8788", allow_insecure_server=True))
    check_server_path(
        GateSettings(server_url="https://soc.example.com", verify_tls=False, allow_insecure_server=True)
    )


def test_allow_insecure_server_silences_the_warning(caplog: pytest.LogCaptureFixture) -> None:
    from tokiwa.gate.servertls import check_server_path

    with caplog.at_level("WARNING", logger="tokiwa.gate.servertls"):
        check_server_path(GateSettings(server_url="http://tokiwa:8788", allow_insecure_server=True))
    assert caplog.text == ""


def test_gate_construction_applies_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    from tokiwa.gate.app import Gate

    monkeypatch.setenv("TOKIWA_STRICT_CONFIG", "1")
    # CI's PostgreSQL job sets this conftest-only variable; strict mode would refuse it as an unknown setting.
    monkeypatch.delenv("TOKIWA_TEST_DATABASE_URL", raising=False)
    transport = httpx.MockTransport(lambda r: httpx.Response(404))
    with pytest.raises(ConfigError):
        Gate(GateSettings(server_url="http://soc.example.com:8788"), server_transport=transport)
    Gate(
        GateSettings(server_url="http://soc.example.com:8788", allow_insecure_server=True),
        server_transport=transport,
    )


def test_cli_flag_reaches_the_settings() -> None:
    assert resolve_settings(GateSettings(), allow_insecure_server=True).allow_insecure_server is True
    assert resolve_settings(GateSettings(allow_insecure_server=True)).allow_insecure_server is True


def test_bundled_compose_files_declare_their_private_server_path() -> None:
    """deploy / lab Gates reach the server over the compose network with plain HTTP: they must say so, or
    TOKIWA_STRICT_CONFIG=1 (set in .env for the server) would turn the warning into a refusal."""
    import re

    root = Path(__file__).resolve().parents[3]
    for name in ("deploy/compose.yaml", "lab/compose.yaml"):
        text = (root / name).read_text(encoding="utf-8")
        assert re.search(r"TOKIWA_GATE__SERVER_URL: http://\S+", text), name
        assert re.search(r'TOKIWA_GATE__ALLOW_INSECURE_SERVER: "true"', text), name
