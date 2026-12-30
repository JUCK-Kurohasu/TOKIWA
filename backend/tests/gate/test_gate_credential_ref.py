"""ADR-0009 S3, Gate side: which requests get a credential reference, and that nothing else about the credential leaves."""

from __future__ import annotations

import base64
import json
import logging
import re

import pytest
from gate_helpers import FakeServer, GateFactory, Upstream, client_for, events_of
from pydantic import SecretStr

from tokiwa.config import ConfigError, DeceptionSettings, GateSettings, Settings
from tokiwa.credential_ref import CREDENTIAL_LABEL, CredentialRefError, CredentialRefs, trusted_ref
from tokiwa.deception.gate_derive import fingerprint, parse_key
from tokiwa.schemas.events import Event
from tokiwa.schemas.response import DecoyRoute

KEY = "5a" * 32
OTHER = "c3" * 32
HEALTH = "/__tokiwa/health"
# A made-up token, put together here so that the secret scan of the repository has nothing to report.
TOKEN = ".".join(
    base64.urlsafe_b64encode(p).rstrip(b"=").decode()
    for p in (b'{"alg":"HS256"}', b'{"sub":"planted"}', b"signature-planted")
)


def refs(key: str = KEY, *cookies: str) -> CredentialRefs:
    return CredentialRefs(parse_key(key), cookies)


def of(*headers: tuple[str, str], by: CredentialRefs | None = None) -> str | None:
    return (by or refs()).of([(k.encode(), v.encode()) for k, v in headers])


# ------------------------------------------------------------------------------------------------------- the reference


def test_same_credential_same_reference_and_nothing_else() -> None:
    a = of(("Authorization", f"Bearer {TOKEN}"))
    assert a is not None and re.fullmatch(r"authorization:[0-9a-f]{16}", a)
    assert a == of(
        ("accept", "*/*"), ("authorization", f"bearer  {TOKEN} ")
    )  # spelling of the header does not matter
    assert a != of(("Authorization", f"Bearer {TOKEN}x"))
    assert a != of(("Authorization", f"Bearer {TOKEN}"), by=refs(OTHER))  # useless without the key
    assert a != of(("X-Api-Key", TOKEN))


@pytest.mark.parametrize(
    ("headers", "kind"),
    [
        ([("Cookie", "theme=dark; PHPSESSID=abc123; _ga=GA1.2")], "cookie"),
        ([("cookie", "theme=dark"), ("cookie", "sessionid=abc123")], "cookie"),  # HTTP/2 may split the header
        ([("Cookie", "connect.sid=s%3Aabc.def"), ("Authorization", "Bearer abc123")], "cookie"),
        ([("Cookie", "theme=dark; _ga=GA1.2"), ("Authorization", "Bearer abc123")], "authorization"),
        ([("Authorization", "Basic dXNlcjpwYXNz")], "authorization"),
        ([("Authorization", "a-bare-key-without-a-scheme")], "authorization"),
        ([("X-API-Key", "k-123456")], "api_key"),
        ([("X-Auth-Token", "k-123456")], "api_key"),
        # Nothing that identifies somebody.
        ([], None),
        ([("Cookie", "theme=dark; _ga=GA1.2")], None),
        ([("Cookie", "PHPSESSID=; sid=null")], None),
        ([("Authorization", "Bearer ")], None),
        ([("Authorization", "Bearer undefined")], None),
        ([("X-Api-Key", "")], None),
        # Another value with every request: each would look like another person.
        ([("Authorization", "AWS4-HMAC-SHA256 Credential=AKIA/20261223/x, Signature=0a1b")], None),
        ([("Authorization", 'Digest username="u", nonce="n", response="r"')], None),
        ([("Authorization", 'OAuth oauth_nonce="n", oauth_signature="s"')], None),
        ([("Authorization", 'Hawk id="d", ts="1", mac="m"')], None),
        (
            [("Cookie", "session=eyJfcGVybWFuZW50Ijp0cnVlfQ.aBcD.sig")],
            None,
        ),  # Flask keeps the session in the value
        # Which of two counts is up to the site.
        ([("Authorization", "Bearer a1b2"), ("Authorization", "Bearer c3d4")], None),
        ([("X-Api-Key", "a1b2"), ("x-api-key", "c3d4")], None),
    ],
)
def test_which_requests_have_a_reference(headers: list[tuple[str, str]], kind: str | None) -> None:
    got = of(*headers)
    assert (got.split(":")[0] if got else None) == kind


def test_the_session_cookie_decides_with_and_without_authorization() -> None:
    """Scripts of a page add Authorization to some requests; the browser sends the cookie with all of them."""
    cookie = ("Cookie", "sessionid=abc123")
    assert of(cookie) == of(cookie, ("Authorization", f"Bearer {TOKEN}")) == of(cookie, ("X-Api-Key", "k"))


def test_two_applications_with_the_same_session_id_are_two() -> None:
    assert of(("Cookie", "PHPSESSID=abc123")) != of(("Cookie", "JSESSIONID=abc123"))


def test_a_cookie_named_by_the_operator() -> None:
    header = ("Cookie", "shop_session=abc123; sessionid=zzz")
    assert of(header, by=refs(KEY, "Shop_Session")) == of(
        ("Cookie", "shop_session=abc123"), by=refs(KEY, "shop_session")
    )
    assert of(header) == of(("Cookie", "sessionid=zzz"))  # without the setting the usual names are used


# ----------------------------------------------------------------------------------------------------------- the event


async def test_events_carry_the_reference_and_never_the_credential(
    make_gate: GateFactory, fake_server: FakeServer, upstream: Upstream
) -> None:
    fake_server.set_policy(
        decoys=[DecoyRoute(asset_id="a1", kind="decoy_path", path="/.env", body="DB_PASSWORD=x\n")]
    )
    app, gate = await make_gate(credential_ref_key=SecretStr(KEY))
    async with client_for(app) as c:
        await c.get("/orders", headers={"Cookie": "sessionid=PLANTED-cookie-value"})
        await c.get("/orders?page=2", headers={"Cookie": "sessionid=PLANTED-cookie-value"})
        await c.get("/.env", headers={"Cookie": "sessionid=PLANTED-cookie-value"})
        await c.get("/orders", headers={"Authorization": f"Bearer {TOKEN}"})
        await c.get("/orders")
    sent = [Event.model_validate(e) for e in await events_of(gate, fake_server)]
    http = [e for e in sent if e.dataset == "gate.http"]
    (trap,) = [e for e in sent if e.dataset == "gate.deception"]
    got = [trusted_ref(e.dataset, e.labels) for e in http]
    assert got[0] is not None and got[0] == got[1] == got[2]
    assert got[3] is not None and got[3] != got[0] and got[4] is None
    assert (
        trusted_ref(trap.dataset, trap.labels) == got[0]
    )  # the server ends that credential's own session with it
    wire = json.dumps(fake_server.batches)
    assert "PLANTED-cookie-value" not in wire and TOKEN not in wire and KEY not in wire
    assert upstream.header(0, "cookie") == ["sessionid=PLANTED-cookie-value"]  # the site is not affected


async def test_the_reference_does_not_depend_on_what_is_stored(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    """Same credential, same reference, also when padding pushes headers out of the event."""
    app, gate = await make_gate(credential_ref_key=SecretStr(KEY))
    async with client_for(app) as c:
        await c.get("/orders", headers={"X-Api-Key": "k-PLANTED"})
        await c.get(
            "/orders", headers=[*((f"X-Pad-{i}", "v") for i in range(90)), ("X-Api-Key", "k-PLANTED")]
        )
    a, b = [e["labels"].get(CREDENTIAL_LABEL) for e in await events_of(gate, fake_server)]
    assert a is not None and a == b


async def test_off_by_default(make_gate: GateFactory, fake_server: FakeServer) -> None:
    app, gate = await make_gate()
    async with client_for(app) as c:
        await c.get("/orders", headers={"Cookie": "sessionid=abc123"})
    async with client_for(app, "127.0.0.1") as c:
        health = (await c.get(HEALTH)).json()
    (event,) = await events_of(gate, fake_server)
    assert CREDENTIAL_LABEL not in event["labels"]
    assert health["credential_ref_key"] is None and "credential_ref" not in " ".join(
        health.get("degraded", [])
    )


async def test_health_shows_a_fingerprint_to_compare_gates(
    make_gate: GateFactory, fake_server: FakeServer
) -> None:
    fake_server.set_policy()
    app, _ = await make_gate(credential_ref_key=SecretStr(KEY.upper()))
    async with client_for(app, "127.0.0.1") as c:
        health = (await c.get(HEALTH)).json()
    assert (
        health["credential_ref_key"] == fingerprint(parse_key(KEY)) and KEY not in json.dumps(health).lower()
    )
    async with client_for(app, "8.8.8.8") as c:
        assert (await c.get(HEALTH)).json() == {"status": "ok"}  # the details are for operators


# ------------------------------------------------------------------------------------------------- settings that are off


@pytest.mark.parametrize(
    ("overrides", "secret"),
    [
        ({"credential_ref_key": SecretStr("PLANTED-not-hex")}, "PLANTED-not-hex"),
        ({"credential_ref_key": SecretStr("ab12cd34")}, "ab12cd34"),  # too short
        ({"credential_ref_key": SecretStr(OTHER.upper())}, OTHER),  # the key the server has too
        (
            {"credential_ref_key": SecretStr(KEY), "credential_ref_cookies": ["sid", "shop=PLANTED-value"]},
            "PLANTED-value",
        ),
        ({"credential_ref_key": SecretStr(KEY), "credential_ref_cookies": [""]}, KEY),
    ],
    ids=["not-hex", "too-short", "shared-with-the-server", "cookie-with-its-value", "empty-cookie-name"],
)
async def test_settings_that_cannot_be_used_are_reported_and_not_repeated(
    make_gate: GateFactory,
    fake_server: FakeServer,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    overrides: dict[str, object],
    secret: str,
) -> None:
    settings.deception.gate_derive_key = SecretStr(OTHER)
    fake_server.set_policy()
    with caplog.at_level(logging.ERROR):
        app, gate = await make_gate(**overrides)
    assert "requests get no credential reference" in caplog.text
    async with client_for(app) as c:
        assert (
            await c.get("/orders", headers={"Cookie": "sid=abc123"})
        ).status_code == 200  # the site goes on working
    (event,) = await events_of(gate, fake_server)
    assert CREDENTIAL_LABEL not in event["labels"]
    async with client_for(app, "127.0.0.1") as c:
        health = (await c.get(HEALTH)).json()
    assert health["status"] == "degraded" and health["credential_ref_key"] is None
    assert any(r.startswith("credential_ref_key: gate.credential_ref_") for r in health["degraded"])
    assert secret.lower() not in (caplog.text + json.dumps(health)).lower()

    monkeypatch.setenv("TOKIWA_STRICT_CONFIG", "1")
    with pytest.raises(ConfigError) as exc:
        await make_gate(**overrides)
    assert "TOKIWA_STRICT_CONFIG" in str(exc.value) and secret.lower() not in str(exc.value).lower()


def test_cookie_names_without_a_key_do_nothing() -> None:
    gate = GateSettings(credential_ref_cookies=["not a name"])
    assert CredentialRefs.from_settings(gate, DeceptionSettings()) is None
    gate.credential_ref_key = SecretStr("  ")
    assert CredentialRefs.from_settings(gate, DeceptionSettings()) is None
    gate.credential_ref_key = SecretStr(KEY)
    with pytest.raises(CredentialRefError, match="entry 1 is not the name of a cookie"):
        CredentialRefs.from_settings(gate, DeceptionSettings())
