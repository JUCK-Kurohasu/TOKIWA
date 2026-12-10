"""Issue #244 (server side): the hybrid Ed25519 + ML-DSA-65 answer is sent only to a Gate that asks for it, only when the
server has an ML-DSA key, and Gates that do not ask get today's response."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tokiwa import cli
from tokiwa import policy_signing as ps
from tokiwa.config import Settings

ASK = {ps.ENVELOPE_REQUEST_HEADER: "1"}


def _enable_ml_dsa(settings: Settings) -> str:
    key = ps.load_mldsa_signing_key(settings.server.data_dir, create=True)
    assert key is not None
    ps.reset_cache()
    return ps.mldsa_pin_text(key.public_key())


async def _pins(client: httpx.AsyncClient, admin_headers: dict[str, str]) -> ps.Pins:
    info = (await client.get("/api/v1/gate/policy-key", headers=admin_headers)).json()
    assert info["mldsa65_pin"]
    return ps.parse_pins(f"{info['public_key']},{info['mldsa65_pin']}")


async def test_asked_and_configured_the_answer_is_the_envelope_and_it_verifies(
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    admin_headers: dict[str, str],
    settings: Settings,
) -> None:
    _enable_ml_dsa(settings)
    r = await client.get("/api/v1/gate/policy", headers={**ingest_headers, **ASK})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(ps.ENVELOPE_MEDIA_TYPE)
    assert ps.SIGNATURE_HEADER.lower() not in r.headers  # nothing signature-sized in a header
    assert max(len(k) + len(v) for k, v in r.headers.items()) < 1024
    opened = ps.open_envelope(r.content)
    assert opened is not None
    body, bundle = opened
    assert json.loads(body)["version"] == r.headers["etag"].strip('"')
    assert ps.verify_hybrid(await _pins(client, admin_headers), body, bundle) is None
    assert ps.ENVELOPE_REQUEST_HEADER in r.headers["vary"]
    assert b"PRIVATE" not in r.content


async def test_a_gate_that_does_not_ask_gets_todays_response_even_when_ml_dsa_is_configured(
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    admin_headers: dict[str, str],
    settings: Settings,
) -> None:
    _enable_ml_dsa(settings)
    r = await client.get("/api/v1/gate/policy", headers=ingest_headers)
    assert r.headers["content-type"].startswith("application/json")
    assert not r.headers["content-type"].startswith(ps.ENVELOPE_MEDIA_TYPE)
    assert "policy_b64" not in r.text and r.json()["version"]
    info = (await client.get("/api/v1/gate/policy-key", headers=admin_headers)).json()
    # exactly the Ed25519 header check an old Gate (or an Ed25519-only pin) does
    assert (
        ps.verify_body(
            ps.parse_public_keys(info["public_key"]),
            r.content,
            r.headers[ps.SIGNATURE_HEADER],
            r.headers[ps.KEY_ID_HEADER],
        )
        is None
    )


@pytest.mark.parametrize("value", ["0", "", "yes", "envelope"])
async def test_only_the_documented_value_asks_for_the_envelope(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], settings: Settings, value: str
) -> None:
    _enable_ml_dsa(settings)
    r = await client.get("/api/v1/gate/policy", headers={**ingest_headers, ps.ENVELOPE_REQUEST_HEADER: value})
    assert (
        r.headers["content-type"].startswith("application/json") and ps.SIGNATURE_HEADER.lower() in r.headers
    )


async def test_asked_but_no_ml_dsa_key_the_answer_is_the_ed25519_one_and_nothing_is_created(
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level("WARNING"):
        r = await client.get("/api/v1/gate/policy", headers={**ingest_headers, **ASK})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert ps.SIGNATURE_HEADER.lower() in r.headers
    assert not ps.mldsa_key_file(settings.server.data_dir).exists()  # never created on the request path
    assert "policy-key --mldsa" in caplog.text


async def test_an_unusable_ml_dsa_key_never_stops_policy_delivery(
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    path = ps.mldsa_key_file(settings.server.data_dir)
    path.write_text("-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n")
    path.chmod(0o600)
    ps.reset_cache()
    with caplog.at_level("ERROR"):
        r = await client.get("/api/v1/gate/policy", headers={**ingest_headers, **ASK})
    assert r.status_code == 200 and r.json()["version"] and ps.SIGNATURE_HEADER.lower() in r.headers
    assert "cannot sign with ML-DSA-65" in caplog.text


async def test_a_ml_dsa_build_problem_is_logged_and_answered_with_the_ed25519_form(
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from tokiwa.api.routes import gate as gate_routes

    _enable_ml_dsa(settings)

    def boom(_: Path) -> object:
        raise ps.MLDSAUnavailable("no ML-DSA in this build")

    monkeypatch.setattr(gate_routes, "cached_mldsa_signing_key", boom)
    with caplog.at_level("ERROR"):
        r = await client.get("/api/v1/gate/policy", headers={**ingest_headers, **ASK})
    assert r.status_code == 200 and ps.SIGNATURE_HEADER.lower() in r.headers


async def test_the_unchanged_answer_is_still_a_bodyless_304_for_a_gate_that_asks(
    client: httpx.AsyncClient, ingest_headers: dict[str, str], settings: Settings
) -> None:
    _enable_ml_dsa(settings)
    first = await client.get("/api/v1/gate/policy", headers={**ingest_headers, **ASK})
    r = await client.get(
        "/api/v1/gate/policy", headers={**ingest_headers, **ASK, "If-None-Match": first.headers["etag"]}
    )
    assert r.status_code == 304 and r.content == b""


async def test_the_key_file_is_private_stable_and_rotates_when_deleted(
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    admin_headers: dict[str, str],
    settings: Settings,
) -> None:
    pin = _enable_ml_dsa(settings)
    path = ps.mldsa_key_file(settings.server.data_dir)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and b"PRIVATE KEY" in path.read_bytes()
    info = (await client.get("/api/v1/gate/policy-key", headers=admin_headers)).json()
    assert info["mldsa65_pin"] == pin and info["public_key"].startswith("ed25519:")
    assert "PRIVATE" not in json.dumps(info)
    # rotation: a new file means a new fingerprint, picked up without a restart; the old pin then no longer verifies
    path.unlink()
    _enable_ml_dsa(settings)
    new = (await client.get("/api/v1/gate/policy-key", headers=admin_headers)).json()["mldsa65_pin"]
    assert new != pin
    r = await client.get("/api/v1/gate/policy", headers={**ingest_headers, **ASK})
    opened = ps.open_envelope(r.content)
    assert opened is not None
    old_pins = ps.Pins(ps.parse_public_keys(info["public_key"]), ps.parse_pins(pin).mldsa65)
    assert ps.verify_hybrid(old_pins, *opened) == ps.MLDSA_KEY_UNPINNED


async def test_policy_key_endpoint_has_no_ml_dsa_pin_until_the_key_exists(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    info = (await client.get("/api/v1/gate/policy-key", headers=admin_headers)).json()
    assert info["mldsa65_pin"] is None and info["algorithm"] == "ed25519"


# ------------------------------------------------------------------------------------------ CLI
def test_policy_key_command_creates_the_ml_dsa_key_only_when_asked(settings: Settings) -> None:
    runner = CliRunner()
    plain = json.loads(runner.invoke(cli.app, ["gate", "policy-key", "--json"]).output)
    assert plain["mldsa65_pin"] is None and not ps.mldsa_key_file(settings.server.data_dir).exists()

    result = runner.invoke(cli.app, ["gate", "policy-key", "--mldsa", "--json"])
    assert result.exit_code == 0, result.output
    info = json.loads(result.output)
    assert info["mldsa65_pin"].startswith("mldsa65:") and len(info["mldsa65_pin"]) == len("mldsa65:") + 64
    assert info["key_id"] == plain["key_id"]  # the Ed25519 key is the same one
    assert "PRIVATE" not in result.output
    assert stat.S_IMODE(os.stat(info["mldsa65_key_file"]).st_mode) == 0o600
    # once it exists it is printed without --mldsa, and does not change
    again = json.loads(runner.invoke(cli.app, ["gate", "policy-key", "--json"]).output)
    assert again["mldsa65_pin"] == info["mldsa65_pin"]
    pins = ps.parse_pins(f"{info['public_key']},{info['mldsa65_pin']}")
    assert len(pins.ed25519) == 1 and len(pins.mldsa65) == 1


def test_policy_key_command_text_names_both_pins_and_the_backup(settings: Settings) -> None:
    out = CliRunner().invoke(cli.app, ["gate", "policy-key", "--mldsa"]).output
    assert "ML-DSA-65:  mldsa65:" in out and "BOTH signatures" in out and "`tokiwa backup` includes it" in out
    assert "PRIVATE" not in out
    before = CliRunner().invoke(cli.app, ["gate", "policy-key"]).output  # exists now: still printed
    assert "mldsa65:" in before


def test_policy_key_command_without_the_ml_dsa_key_says_hybrid_is_off(settings: Settings) -> None:
    out = CliRunner().invoke(cli.app, ["gate", "policy-key"]).output
    assert "not configured (hybrid off)" in out and "policy-key --mldsa" in out


def test_policy_key_command_prints_the_ed25519_key_and_fails_when_ml_dsa_is_unusable(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_module() -> None:
        raise ps.MLDSAUnavailable("this cryptography build has no ML-DSA")

    monkeypatch.setattr(ps, "_mldsa", no_module)
    result = CliRunner().invoke(cli.app, ["gate", "policy-key", "--mldsa"])
    assert result.exit_code == 1
    assert "public key: ed25519:" in result.output  # the Ed25519 half is still given
    assert "no ML-DSA" in result.output  # (stderr is mixed into output by the runner)
    assert not ps.mldsa_key_file(settings.server.data_dir).exists()


async def test_gate_policy_manager_against_the_real_endpoint_hybrid_and_legacy(
    app: object,
    client: httpx.AsyncClient,
    ingest_headers: dict[str, str],
    admin_headers: dict[str, str],
    settings: Settings,
) -> None:
    """Real server, real Gate code: hybrid pin works (200 then 304); the Ed25519-only pin of the same server keeps
    working; a hybrid pin against a server WITHOUT its ML-DSA key is refused (no silent downgrade)."""
    from tokiwa.gate.policy import PolicyManager

    token = ingest_headers["X-Tokiwa-Token"]
    transport = httpx.ASGITransport(app=app)  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        # server has no ML-DSA key yet: the hybrid Gate refuses, the Ed25519-only Gate is fine
        key = (await client.get("/api/v1/gate/policy-key", headers=admin_headers)).json()["public_key"]
        fake_pin = ps.parse_pins(key + ",mldsa65:" + "ab" * 32)
        hybrid_early = PolicyManager(
            http, "http://testserver", token, pinned_keys=fake_pin.ed25519, pinned_mldsa=fake_pin.mldsa65
        )
        assert await hybrid_early.refresh() is False and hybrid_early.last_rejection == ps.ENVELOPE_MISSING

        _enable_ml_dsa(settings)
        pins = await _pins(client, admin_headers)
        both = PolicyManager(
            http, "http://testserver", token, pinned_keys=pins.ed25519, pinned_mldsa=pins.mldsa65
        )
        assert await both.refresh() is True, both.last_error
        assert both.stats()["policy_signature"] == "verified"
        assert await both.refresh() is False and both.errors == 0  # 304, still verified
        assert both.stats()["policy_signature"] == "verified"

        legacy = PolicyManager(http, "http://testserver", token, pinned_keys=pins.ed25519)
        assert await legacy.refresh() is True and legacy.stats()["policy_signature"] == "verified"

        wrong = PolicyManager(
            http, "http://testserver", token, pinned_keys=pins.ed25519, pinned_mldsa=fake_pin.mldsa65
        )
        assert await wrong.refresh() is False and wrong.last_rejection == ps.MLDSA_KEY_UNPINNED
