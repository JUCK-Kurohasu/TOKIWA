"""Audit #139: the Gate refuses a policy that is not signed by the server key it pinned - fetched or saved."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gate_helpers import FakeServer, FakeTime

from tokiwa import policy_signing as ps
from tokiwa.config import ConfigError, GateSettings
from tokiwa.gate.netmatch import parse_ip
from tokiwa.gate.policy import FULL_FETCH_SECONDS, PolicyManager, pinned_keys_from

EVIL_IP = "203.0.113.66"


def _manager(
    fake_server: FakeServer,
    *,
    pin: Ed25519PrivateKey | list[Ed25519PrivateKey] | None,
    cache: Path | None = None,
    clock: Callable[[], float] | None = None,
) -> PolicyManager:
    keys = [pin] if isinstance(pin, Ed25519PrivateKey) else list(pin or [])
    pinned = ps.parse_public_keys(",".join(ps.public_key_text(k.public_key()) for k in keys)) if keys else []
    client = httpx.AsyncClient(transport=httpx.MockTransport(fake_server.handler))
    extra = {"clock": clock} if clock else {}
    return PolicyManager(client, "http://tokiwa.test", "tkw_x", cache_file=cache, pinned_keys=pinned, **extra)  # type: ignore[arg-type]


def _blocked(m: PolicyManager, ip: str) -> bool:
    return m.current.blocked.lookup(parse_ip(ip)) is not None


async def test_signed_policy_is_installed_and_reported_verified(fake_server: FakeServer) -> None:
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key = key
    fake_server.set_policy("v1", blocked=["198.51.100.7"])
    m = _manager(fake_server, pin=key)
    assert m.stats()["policy_signature"] == "none"
    assert await m.refresh() is True
    assert _blocked(m, "198.51.100.7")
    stats = m.stats()
    assert stats["policy_signature"] == "verified" and stats["pinned_keys"] == 1
    assert stats["signature_key_id"] == ps.key_id_of(key.public_key())
    assert stats["rejected"] == 0 and stats["last_rejection"] is None


@pytest.mark.parametrize(
    "tamper_name",
    ["body_changed", "body_appended", "headers_removed", "signature_cut", "signature_garbage", "foreign_key"],
)
async def test_bad_answers_are_refused_and_the_last_good_policy_stays(
    fake_server: FakeServer, tamper_name: str
) -> None:
    key, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    fake_server.signing_key = key
    fake_server.set_policy("good", blocked=["198.51.100.7"])
    m = _manager(fake_server, pin=key)
    assert await m.refresh() is True

    evil = {"version": "evil", "generated_at": "2099-01-01T00:00:00Z", "blocked": [], "deceive": [EVIL_IP]}

    def tamper(headers: dict[str, str], body: bytes) -> tuple[dict[str, str], bytes]:
        sig = ps.SIGNATURE_HEADER
        if tamper_name == "body_changed":
            return headers, json.dumps(evil).encode()  # the genuine signature, someone else's content
        if tamper_name == "body_appended":
            return headers, body + b" "
        if tamper_name == "headers_removed":
            return {"content-type": "application/json"}, json.dumps(evil).encode()
        if tamper_name == "signature_cut":
            return {**headers, sig: headers[sig][:20]}, json.dumps(evil).encode()
        if tamper_name == "signature_garbage":
            return {**headers, sig: "!!not base64!!"}, json.dumps(evil).encode()
        forged = ps.signature_headers(attacker, json.dumps(evil).encode())
        return {**headers, **forged}, json.dumps(evil).encode()

    fake_server.set_policy("evil", deceive=[EVIL_IP])
    fake_server.tamper = tamper
    assert await m.refresh() is False
    assert m.current.version == "good"  # the last good policy is still enforced
    assert _blocked(m, "198.51.100.7") and m.current.deceive.lookup(parse_ip(EVIL_IP)) is None
    stats = m.stats()
    assert stats["rejected"] == 1 and stats["last_rejection"] in {
        ps.MISSING,
        ps.MALFORMED,
        ps.UNKNOWN_KEY,
        ps.INVALID,
    }
    assert stats["errors"] == 1 and "rejected" in str(stats["last_error"])
    assert stats["policy_signature"] == "verified"  # of the policy still installed


async def test_rejection_reasons_are_specific(fake_server: FakeServer) -> None:
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    fake_server.set_policy("v1")
    m = _manager(fake_server, pin=key)
    # unsigned server (older version, or a stripped header)
    assert await m.refresh() is False
    assert m.last_rejection == ps.MISSING
    # signed with a key that is not pinned
    fake_server.signing_key = other
    assert await m.refresh() is False
    assert m.last_rejection == ps.UNKNOWN_KEY
    # the right server key again: recovers, and the rejection is forgotten
    fake_server.signing_key = key
    assert await m.refresh() is True
    assert m.last_rejection is None and m.rejected == 2


async def test_without_a_pin_the_policy_is_accepted_but_reported_unverified(
    fake_server: FakeServer, caplog: pytest.LogCaptureFixture
) -> None:
    fake_server.set_policy("v1", blocked=["198.51.100.7"])  # not even signed
    m = _manager(fake_server, pin=None)
    with caplog.at_level("WARNING", logger="tokiwa.gate.policy"):
        assert await m.refresh() is True
        fake_server.set_policy("v2", blocked=["198.51.100.8"])
        assert await m.refresh() is True
    assert m.stats()["policy_signature"] == "unverified" and m.stats()["pinned_keys"] == 0
    assert caplog.text.count("NOT verified") == 1  # said once, not on every poll
    # A signed answer is not "verified" either without a key to check it against.
    fake_server.signing_key = Ed25519PrivateKey.generate()
    fake_server.set_policy("v3")
    assert await m.refresh() is True
    assert m.stats()["policy_signature"] == "unverified"


async def test_any_pinned_key_is_enough_so_the_server_key_can_rotate(fake_server: FakeServer) -> None:
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    fake_server.signing_key = new
    fake_server.set_policy("v1", blocked=["198.51.100.7"])
    m = _manager(fake_server, pin=[old, new])
    assert await m.refresh() is True
    assert m.stats()["signature_key_id"] == ps.key_id_of(new.public_key())


async def test_a_signed_but_unparsable_body_is_still_refused_safely(fake_server: FakeServer) -> None:
    key = Ed25519PrivateKey.generate()
    fake_server.set_policy("good", blocked=["198.51.100.7"])
    fake_server.signing_key = key
    m = _manager(fake_server, pin=key)
    assert await m.refresh() is True

    def junk(headers: dict[str, str], body: bytes) -> tuple[dict[str, str], bytes]:
        junk_body = b'{"version": 1}'
        return {**headers, **ps.signature_headers(key, junk_body)}, junk_body

    fake_server.tamper = junk
    assert await m.refresh() is False
    assert m.current.version == "good" and "invalid policy payload" in str(m.last_error)


# ------------------------------------------------------------------------------------------ 304 / If-None-Match


async def test_unchanged_policy_is_confirmed_by_304_and_keeps_its_signature(
    fake_server: FakeServer, fake_time: FakeTime
) -> None:
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key, fake_server.etag_support = key, True
    fake_server.set_policy("v1", blocked=["198.51.100.7"])
    m = _manager(fake_server, pin=key, clock=fake_time.clock)
    assert await m.refresh() is True and fake_server.conditional_requests == 0  # nothing to compare yet
    first_success = m.last_success
    fake_time.advance(5)
    assert await m.refresh() is False  # 304
    assert fake_server.conditional_requests == 1
    assert m.errors == 0 and m.last_success is not None and m.last_success >= first_success  # type: ignore[operator]
    assert m.stats()["policy_signature"] == "verified"
    assert m.stats()["signature_key_id"] == ps.key_id_of(key.public_key())
    # A changed policy still comes through (the server answers 200 to a stale If-None-Match).
    fake_server.set_policy("v2", blocked=["198.51.100.9"])
    fake_time.advance(5)
    assert await m.refresh() is True and _blocked(m, "198.51.100.9")


async def test_a_full_fetch_is_forced_regularly(fake_server: FakeServer, fake_time: FakeTime) -> None:
    """A 304 has no signature: it vouches for "unchanged" only for a short while."""
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key, fake_server.etag_support = key, True
    fake_server.set_policy("v1")
    m = _manager(fake_server, pin=key, clock=fake_time.clock)
    await m.refresh()
    fake_time.advance(5)
    await m.refresh()
    assert fake_server.conditional_requests == 1
    fake_time.advance(FULL_FETCH_SECONDS)
    before = fake_server.conditional_requests
    await m.refresh()  # no If-None-Match: a full, verified answer
    assert fake_server.conditional_requests == before


async def test_304_without_a_policy_or_without_asking_is_a_failure(fake_server: FakeServer) -> None:
    fake_server.set_policy("v1")
    m = _manager(fake_server, pin=None)

    def always_304(request: httpx.Request) -> httpx.Response:
        return httpx.Response(304)

    m._client = httpx.AsyncClient(transport=httpx.MockTransport(always_304))
    assert await m.refresh() is False
    assert m.last_success is None and "304" in str(m.last_error)  # nothing installed: not a confirmation
    # Even with a policy installed, a 304 to a request that was not conditional (full fetch due) is refused.
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key = key
    pinned = _manager(fake_server, pin=key)
    assert await pinned.refresh() is True
    pinned._client = httpx.AsyncClient(transport=httpx.MockTransport(always_304))
    pinned._last_full_fetch = -1e9
    assert await pinned.refresh() is False and "304" in str(pinned.last_error)


async def test_an_unverified_installed_policy_is_never_confirmed_by_304_when_pinned(
    fake_server: FakeServer, tmp_path: Path
) -> None:
    """Pinned, but the installed policy came from a legacy (unsigned) place: ask for the full, signed body."""
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key, fake_server.etag_support = key, True
    fake_server.set_policy("v1")
    m = _manager(fake_server, pin=key)
    m.apply(fake_server.policy)  # type: ignore[arg-type]  # installed without a verified signature
    assert m._may_send_etag() is False


# ------------------------------------------------------------------------------------------ saved copy


def _cache_doc(path: Path) -> dict[str, str]:
    doc: dict[str, str] = json.loads(path.read_bytes())
    return doc


async def test_saved_policy_carries_the_signature_and_is_verified_on_load(
    fake_server: FakeServer, tmp_path: Path
) -> None:
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key = key
    fake_server.set_policy("v1", blocked=["198.51.100.7"])
    cache = tmp_path / "gate-policy.json"
    assert await _manager(fake_server, pin=key, cache=cache).refresh() is True
    doc = _cache_doc(cache)
    assert doc["format"] == 1 and doc["key_id"] == ps.key_id_of(key.public_key()) and doc["signature"]
    assert b"198.51.100.7" in base64.b64decode(doc["policy_b64"])

    fake_server.down = True
    restarted = _manager(fake_server, pin=key, cache=cache)
    assert restarted.load_cache() is True
    assert _blocked(restarted, "198.51.100.7")
    assert restarted.stats()["policy_signature"] == "verified" and restarted.source == "cache"


@pytest.mark.parametrize("edit", ["policy", "signature", "key_id", "other_signed_content"])
async def test_tampered_cache_is_not_enforced_when_pinned(
    fake_server: FakeServer, tmp_path: Path, edit: str
) -> None:
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key = key
    fake_server.set_policy("v1", blocked=["198.51.100.7"])
    cache = tmp_path / "gate-policy.json"
    await _manager(fake_server, pin=key, cache=cache).refresh()
    doc = _cache_doc(cache)
    if edit == "policy":  # an attacker with write access empties the blocklist (the "全消去")
        body = json.loads(base64.b64decode(doc["policy_b64"]))
        body["blocked"] = []
        doc["policy_b64"] = base64.b64encode(json.dumps(body).encode()).decode()
    elif edit == "signature":
        doc["signature"] = base64.b64encode(b"\x00" * 64).decode()
    elif edit == "key_id":
        doc["key_id"] = "0" * 16
    else:  # a validly signed body from some other key
        evil = json.dumps(
            {"version": "evil", "generated_at": "2099-01-01T00:00:00Z", "deceive": [EVIL_IP]}
        ).encode()
        forged = ps.signature_headers(Ed25519PrivateKey.generate(), evil)
        doc.update(policy_b64=base64.b64encode(evil).decode(), signature=forged[ps.SIGNATURE_HEADER])
    cache.write_text(json.dumps(doc), encoding="utf-8")

    fake_server.down = True
    restarted = _manager(fake_server, pin=key, cache=cache)
    assert restarted.load_cache() is False
    assert restarted.current.version is None and restarted.stats()["rejected"] == 1
    assert str(restarted.last_rejection).startswith("cache_")


async def test_legacy_unsigned_cache_is_refused_when_pinned_and_accepted_otherwise(
    fake_server: FakeServer, tmp_path: Path
) -> None:
    key = Ed25519PrivateKey.generate()
    fake_server.set_policy("v1", blocked=["198.51.100.7"])  # saved by an older Gate: the raw body
    cache = tmp_path / "gate-policy.json"
    await _manager(fake_server, pin=None, cache=cache).refresh()
    assert "format" not in _cache_doc(cache)

    pinned = _manager(fake_server, pin=key, cache=cache)
    assert pinned.load_cache() is False and pinned.last_rejection == f"cache_{ps.MISSING}"
    unpinned = _manager(fake_server, pin=None, cache=cache)
    assert unpinned.load_cache() is True and unpinned.stats()["policy_signature"] == "unverified"


async def test_unpinned_gate_still_saves_the_signature_for_a_later_pin(
    fake_server: FakeServer, tmp_path: Path
) -> None:
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key = key
    fake_server.set_policy("v1", blocked=["198.51.100.7"])
    cache = tmp_path / "gate-policy.json"
    await _manager(fake_server, pin=None, cache=cache).refresh()
    later = _manager(fake_server, pin=key, cache=cache)  # the operator pins the key afterwards
    assert later.load_cache() is True and later.stats()["policy_signature"] == "verified"


async def test_pinned_gate_does_not_overwrite_its_cache_with_a_refused_policy(
    fake_server: FakeServer, tmp_path: Path
) -> None:
    key = Ed25519PrivateKey.generate()
    fake_server.signing_key = key
    fake_server.set_policy("good", blocked=["198.51.100.7"])
    cache = tmp_path / "gate-policy.json"
    m = _manager(fake_server, pin=key, cache=cache)
    await m.refresh()
    saved = cache.read_bytes()
    fake_server.signing_key = None  # stripped / unsigned from now on
    fake_server.set_policy("evil", deceive=[EVIL_IP])
    assert await m.refresh() is False
    assert cache.read_bytes() == saved


def test_corrupt_cache_envelope_is_ignored(fake_server: FakeServer, tmp_path: Path) -> None:
    cache = tmp_path / "gate-policy.json"
    for text in (
        '{"format": 1}',
        '{"format": 9, "policy_b64": "AA=="}',
        '{"format": 1, "policy_b64": "***"}',
        "[1]",
        "{",
    ):
        cache.write_text(text, encoding="utf-8")
        assert _manager(fake_server, pin=None, cache=cache).load_cache() is False


# ------------------------------------------------------------------------------------------ configuration


def test_pins_come_from_the_value_and_or_a_file(tmp_path: Path) -> None:
    a, b = Ed25519PrivateKey.generate().public_key(), Ed25519PrivateKey.generate().public_key()
    pin_file = tmp_path / "pins.txt"
    pin_file.write_text(f"# server keys\n{ps.public_key_text(b)}\n", encoding="utf-8")
    assert pinned_keys_from(GateSettings()) == []
    assert (
        pinned_keys_from(GateSettings(policy_public_key="  ")) == []
    )  # blank = unset (compose passes blanks)
    only_value = pinned_keys_from(GateSettings(policy_public_key=ps.public_key_text(a)))
    assert [k.key_id for k in only_value] == [ps.key_id_of(a)]
    both = pinned_keys_from(
        GateSettings(policy_public_key=ps.public_key_text(a), policy_public_key_file=pin_file)
    )
    assert [k.key_id for k in both] == [ps.key_id_of(a), ps.key_id_of(b)]


def test_a_broken_pin_refuses_startup_instead_of_disabling_verification(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="unusable"):
        pinned_keys_from(GateSettings(policy_public_key="ed25519:definitely-not-a-key"))
    with pytest.raises(ConfigError, match="unusable"):
        pinned_keys_from(GateSettings(policy_public_key_file=tmp_path / "missing.txt"))
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing here\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="holds no key"):
        pinned_keys_from(GateSettings(policy_public_key_file=empty))


async def test_health_shows_the_signature_state_to_operators(
    make_gate: object, fake_server: FakeServer
) -> None:
    from gate_helpers import client_for

    key = Ed25519PrivateKey.generate()
    fake_server.signing_key = key
    fake_server.set_policy("v1")
    app, gate = await make_gate(policy_public_key=ps.public_key_text(key.public_key()))  # type: ignore[operator]
    async with client_for(app, ip="127.0.0.1") as c:
        body = (await c.get("/__tokiwa/health")).json()
    assert body["policy"]["policy_signature"] == "verified" and body["policy"]["pinned_keys"] == 1
    assert gate.policy.stats()["rejected"] == 0


def test_cli_flags_reach_the_settings(tmp_path: Path) -> None:
    from tokiwa.gate.cli import resolve_settings

    s = resolve_settings(
        GateSettings(), policy_public_key="ed25519:AAAA", policy_public_key_file=tmp_path / "pins.txt"
    )
    assert s.policy_public_key == "ed25519:AAAA" and s.policy_public_key_file == tmp_path / "pins.txt"


def test_policy_key_command_prints_only_the_public_key(settings: object) -> None:
    from typer.testing import CliRunner

    from tokiwa import cli

    result = CliRunner().invoke(cli.app, ["gate", "policy-key", "--json"])
    assert result.exit_code == 0, result.output
    info = json.loads(result.output)
    assert info["public_key"].startswith("ed25519:") and "PRIVATE" not in result.output
    again = json.loads(CliRunner().invoke(cli.app, ["gate", "policy-key", "--json"]).output)
    assert again["key_id"] == info["key_id"]  # created once, then stable
    assert len(ps.parse_public_keys(info["public_key"])) == 1
