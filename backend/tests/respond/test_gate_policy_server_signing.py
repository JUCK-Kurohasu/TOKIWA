"""Audit #139 (server side): ``GET /api/v1/gate/policy`` is signed over the exact response bytes."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import httpx
import pytest

from tokiwa import policy_signing as ps
from tokiwa.config import Settings


def _pinned(info: dict[str, str]) -> list[ps.PinnedKey]:
    return ps.parse_public_keys(info["public_key"])


async def test_policy_is_signed_over_the_response_bytes(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], admin_headers: dict[str, str]
) -> None:
    key_info = (await client.get("/api/v1/gate/policy-key", headers=admin_headers)).json()
    r = await client.get("/api/v1/gate/policy", headers=ingest_headers)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers[ps.KEY_ID_HEADER] == key_info["key_id"]
    # What the Gate verifies: r.content, byte for byte, before any parsing.
    assert (
        ps.verify_body(
            _pinned(key_info), r.content, r.headers[ps.SIGNATURE_HEADER], r.headers[ps.KEY_ID_HEADER]
        )
        is None
    )
    assert (
        ps.verify_body(_pinned(key_info), r.content + b" ", r.headers[ps.SIGNATURE_HEADER], None)
        == ps.INVALID
    )
    # Still the documented model (the Gate parses it as GatePolicy).
    assert r.json()["version"]
    assert r.headers["etag"] == f'"{r.json()["version"]}"'


async def test_key_is_created_private_and_stable(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], settings: Settings
) -> None:
    path = ps.key_file(settings.server.data_dir)
    assert not path.exists()
    first = await client.get("/api/v1/gate/policy", headers=ingest_headers)
    assert path.is_file() and stat.S_IMODE(os.stat(path).st_mode) == 0o600
    second = await client.get("/api/v1/gate/policy", headers=ingest_headers)
    assert first.headers[ps.KEY_ID_HEADER] == second.headers[ps.KEY_ID_HEADER]
    assert b"PRIVATE KEY" in path.read_bytes()  # the file is the secret; nothing of it is in a response
    assert b"PRIVATE KEY" not in first.content


async def test_rotation_by_deleting_the_key_takes_effect_without_restart(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], settings: Settings
) -> None:
    before = (await client.get("/api/v1/gate/policy", headers=ingest_headers)).headers[ps.KEY_ID_HEADER]
    ps.key_file(settings.server.data_dir).unlink()
    after = (await client.get("/api/v1/gate/policy", headers=ingest_headers)).headers[ps.KEY_ID_HEADER]
    assert before != after


async def test_unmodified_answer_has_no_signature_and_no_body(
    client: httpx.AsyncClient, ingest_headers: dict[str, str]
) -> None:
    first = await client.get("/api/v1/gate/policy", headers=ingest_headers)
    r = await client.get(
        "/api/v1/gate/policy", headers={**ingest_headers, "If-None-Match": first.headers["etag"]}
    )
    assert r.status_code == 304 and r.content == b""
    assert ps.SIGNATURE_HEADER.lower() not in r.headers


async def test_signing_trouble_never_stops_policy_delivery(
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from tokiwa.api.routes import gate as gate_routes

    def broken(_: Path) -> object:
        raise PermissionError("read-only file system")

    monkeypatch.setattr(gate_routes, "cached_signing_key", broken)
    with caplog.at_level("ERROR"):
        r = await client.get("/api/v1/gate/policy", headers=ingest_headers)
    assert r.status_code == 200 and r.json()["version"]
    assert ps.SIGNATURE_HEADER.lower() not in r.headers
    assert "serving it unsigned" in caplog.text


async def test_public_key_endpoint_is_admin_only(
    client: httpx.AsyncClient, admin_headers: dict[str, str], ingest_headers: dict[str, str], make_user
) -> None:  # type: ignore[no-untyped-def]
    assert (await client.get("/api/v1/gate/policy-key")).status_code == 401
    # The Gate's own token (scope gate) is not an admin login.
    assert (await client.get("/api/v1/gate/policy-key", headers=ingest_headers)).status_code in (401, 403)
    analyst = await make_user("analyst")
    assert (await client.get("/api/v1/gate/policy-key", headers=analyst)).status_code == 403
    r = await client.get("/api/v1/gate/policy-key", headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["algorithm"] == "ed25519" and body["public_key"].startswith("ed25519:")
    assert "PRIVATE" not in r.text
    assert len(ps.parse_public_keys(body["public_key"])) == 1


def test_key_parsing_is_strict() -> None:
    assert ps.parse_public_keys("") == []
    assert ps.parse_public_keys("# only a comment\n") == []
    for bad in ("ed25519:not-base64!!", "ed25519:AAAA", "garbage", "ed25519:" + "A" * 43):
        with pytest.raises(ValueError):
            ps.parse_public_keys(bad)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    a, b = Ed25519PrivateKey.generate().public_key(), Ed25519PrivateKey.generate().public_key()
    keys = ps.parse_public_keys(
        f"{ps.public_key_text(a)}, {ps.public_key_text(b)}\n# rotation\n{ps.public_key_text(a)}"
    )
    assert [k.key_id for k in keys] == [ps.key_id_of(a), ps.key_id_of(b)]  # de-duplicated, order kept


def test_verify_reasons() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    pinned = ps.parse_public_keys(ps.public_key_text(key.public_key()))
    body = b'{"version":"v1"}'
    good = ps.signature_headers(key, body)
    kid, sig = good[ps.KEY_ID_HEADER], good[ps.SIGNATURE_HEADER]
    assert ps.verify_body(pinned, body, sig, kid) is None
    assert ps.verify_body(pinned, body, sig, None) is None  # key id header is a hint, not required
    assert ps.verify_body(pinned, body, None, kid) == ps.MISSING
    assert ps.verify_body(pinned, body, "", kid) == ps.MISSING
    assert ps.verify_body(pinned, body, "###", kid) == ps.MALFORMED
    assert ps.verify_body(pinned, body, "AAAA", kid) == ps.MALFORMED  # wrong length
    assert ps.verify_body(pinned, body + b"x", sig, kid) == ps.INVALID
    foreign = ps.signature_headers(other, body)
    assert (
        ps.verify_body(pinned, body, foreign[ps.SIGNATURE_HEADER], foreign[ps.KEY_ID_HEADER])
        == ps.UNKNOWN_KEY
    )
    # An interceptor that claims our key id but signs with its own key:
    assert ps.verify_body(pinned, body, foreign[ps.SIGNATURE_HEADER], kid) == ps.INVALID
    # The signature is bound to the domain: a bare signature over the body alone is not accepted.
    import base64

    bare = base64.b64encode(key.sign(body)).decode()
    assert ps.verify_body(pinned, body, bare, kid) == ps.INVALID


async def test_gate_policy_manager_against_the_real_endpoint(
    app: object, client: httpx.AsyncClient, ingest_headers: dict[str, str], admin_headers: dict[str, str]
) -> None:
    """The Gate's PolicyManager (pinned key from the admin endpoint) accepts the real server's answers, 200 then 304."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from tokiwa.gate.policy import PolicyManager

    pin = (await client.get("/api/v1/gate/policy-key", headers=admin_headers)).json()["public_key"]
    token = ingest_headers["X-Tokiwa-Token"]
    transport = httpx.ASGITransport(app=app)  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        m = PolicyManager(http, "http://testserver", token, pinned_keys=ps.parse_public_keys(pin))
        assert await m.refresh() is True, m.last_error
        assert m.stats()["policy_signature"] == "verified"
        assert await m.refresh() is False and m.errors == 0  # If-None-Match -> 304, still verified
        assert m.stats()["policy_signature"] == "verified"
        other = ps.public_key_text(Ed25519PrivateKey.generate().public_key())
        wrong = PolicyManager(http, "http://testserver", token, pinned_keys=ps.parse_public_keys(other))
        assert await wrong.refresh() is False and wrong.last_rejection == ps.UNKNOWN_KEY
