"""Issue #244: hybrid Ed25519 + ML-DSA-65 policy signature - what a Gate with an ML-DSA pin accepts, and above all
what it refuses (the downgrade cases), plus that Gates without an ML-DSA pin are not affected.

The envelope is built by hand in most tests so each one can break exactly one thing.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gate_helpers import FakeServer, FakeTime

from tokiwa import policy_signing as ps
from tokiwa.config import ConfigError, GateSettings
from tokiwa.gate.app import create_gate_app
from tokiwa.gate.netmatch import parse_ip
from tokiwa.gate.policy import CACHE_FORMAT, CACHE_FORMAT_HYBRID, PolicyManager, pins_from

EVIL_IP = "203.0.113.66"
GOOD_IP = "198.51.100.7"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _fp(key: Any) -> str:
    return ps.mldsa_fingerprint(ps.mldsa_public_raw(key.public_key()))


class Setup:
    """A server key pair, the matching Gate pins, and a PolicyManager factory."""

    def __init__(self, fake_server: FakeServer) -> None:
        self.server = fake_server
        self.ed = Ed25519PrivateKey.generate()
        self.ml = mldsa.MLDSA65PrivateKey.generate()
        fake_server.signing_key = self.ed
        fake_server.mldsa_key = self.ml

    def manager(
        self,
        *,
        ed: list[Ed25519PrivateKey] | None = None,
        ml: list[Any] | None = None,
        cache: Path | None = None,
        clock: Callable[[], float] | None = None,
    ) -> PolicyManager:
        eds = [self.ed] if ed is None else ed
        mls = [self.ml] if ml is None else ml
        pinned = (
            ps.parse_public_keys(",".join(ps.public_key_text(k.public_key()) for k in eds)) if eds else []
        )
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.server.handler))
        extra: dict[str, Any] = {"clock": clock} if clock else {}
        return PolicyManager(
            client,
            "http://tokiwa.test",
            "tkw_x",
            cache_file=cache,
            pinned_keys=pinned,
            pinned_mldsa=[_fp(k) for k in mls],
            **extra,
        )

    def envelope(
        self,
        body: bytes,
        *,
        ed_signer: Ed25519PrivateKey | None = None,
        ml_signer: Any = None,
        ml_public: Any = None,
        context: bytes = ps.MLDSA_CONTEXT,
        ml_body: bytes | None = None,
        with_mldsa: bool = True,
    ) -> bytes:
        """An envelope for ``body`` with one thing optionally wrong."""
        signer = ed_signer or self.ed
        doc: dict[str, Any] = {
            "format": ps.ENVELOPE_FORMAT,
            "policy_b64": _b64(body),
            "ed25519": {
                "key_id": ps.key_id_of(self.ed.public_key()),
                "signature": ps.sign_body(signer, body),
            },
        }
        if with_mldsa:
            sk = ml_signer or self.ml
            doc["mldsa65"] = {
                "public_key": _b64(ps.mldsa_public_raw((ml_public or sk).public_key())),
                "signature": _b64(sk.sign(ml_body if ml_body is not None else body, context=context)),
            }
        return json.dumps(doc).encode()

    def serve(self, build: Callable[[bytes], bytes], *, content_type: str = ps.ENVELOPE_MEDIA_TYPE) -> None:
        """Whatever the server really would send, replaced by ``build(policy bytes)``."""

        def tamper(headers: dict[str, str], body: bytes) -> tuple[dict[str, str], bytes]:
            opened = ps.open_envelope(body)
            inner = opened[0] if opened else body
            return {"content-type": content_type}, build(inner)

        self.server.tamper = tamper


@pytest.fixture
def hybrid(fake_server: FakeServer) -> Setup:
    fake_server.set_policy("good", blocked=[GOOD_IP])
    return Setup(fake_server)


def _blocked(m: PolicyManager, ip: str) -> bool:
    return m.current.blocked.lookup(parse_ip(ip)) is not None


async def _first_good_then(hybrid: Setup, m: PolicyManager) -> None:
    """Install a genuine policy first, so 'the last good policy stays' is observable."""
    assert await m.refresh() is True
    assert m.stats()["policy_signature"] == "verified"
    hybrid.server.set_policy("evil", deceive=[EVIL_IP])


def _assert_refused(m: PolicyManager, reason: str) -> None:
    assert m.current.version == "good", "the last good policy must stay in force"
    assert _blocked(m, GOOD_IP) and m.current.deceive.lookup(parse_ip(EVIL_IP)) is None
    assert m.stats()["last_rejection"] == reason
    assert m.rejected == 1


# ------------------------------------------------------------------------------------------ accepted
async def test_a_gate_pinned_to_both_installs_a_hybrid_signed_policy(hybrid: Setup) -> None:
    m = hybrid.manager()
    assert await m.refresh() is True
    assert _blocked(m, GOOD_IP)
    stats = m.stats()
    assert (
        stats["policy_signature"] == "verified" and stats["pinned_keys"] == 1 and stats["pinned_mldsa65"] == 1
    )
    assert stats["rejected"] == 0 and hybrid.server.envelope_requests == 1


async def test_the_unchanged_check_keeps_working_and_still_asks_for_the_envelope(hybrid: Setup) -> None:
    hybrid.server.etag_support = True
    now = [0.0]
    m = hybrid.manager(clock=lambda: now[0])
    assert await m.refresh() is True
    now[0] += 5
    assert await m.refresh() is False  # 304: nothing new, nothing refused
    assert hybrid.server.conditional_requests == 1
    assert m.rejected == 0 and m.stats()["policy_signature"] == "verified"
    assert hybrid.server.envelope_requests == 2


async def test_a_rotation_pin_lists_alternatives_within_each_algorithm(hybrid: Setup) -> None:
    """Two ML-DSA fingerprints (and two Ed25519 keys) are pinned while a key is replaced: either one is enough, per algorithm."""
    old_ml = mldsa.MLDSA65PrivateKey.generate()
    old_ed = Ed25519PrivateKey.generate()
    m = hybrid.manager(ed=[old_ed, hybrid.ed], ml=[old_ml, hybrid.ml])
    assert await m.refresh() is True
    assert m.stats()["pinned_keys"] == 2 and m.stats()["pinned_mldsa65"] == 2


async def test_and_across_algorithms_a_pinned_ml_dsa_key_does_not_rescue_an_unpinned_ed25519_key(
    hybrid: Setup,
) -> None:
    m = hybrid.manager(ed=[Ed25519PrivateKey.generate()], ml=[hybrid.ml])  # the Ed25519 pin is someone else's
    assert await m.refresh() is False
    assert m.stats()["last_rejection"] == ps.UNKNOWN_KEY


# ------------------------------------------------------------------------------------------ downgrade cases
async def test_a_valid_ed25519_signature_alone_is_refused_when_ml_dsa_is_pinned(hybrid: Setup) -> None:
    """(a) The ML-DSA half stripped out of an otherwise perfect envelope."""
    m = hybrid.manager()
    await _first_good_then(hybrid, m)
    hybrid.serve(lambda inner: hybrid.envelope(inner, with_mldsa=False))
    assert await m.refresh() is False
    _assert_refused(m, ps.MLDSA_MISSING)


async def test_empty_ml_dsa_fields_count_as_stripped(hybrid: Setup) -> None:
    m = hybrid.manager()
    await _first_good_then(hybrid, m)

    def build(inner: bytes) -> bytes:
        doc = json.loads(hybrid.envelope(inner))
        doc["mldsa65"] = {"public_key": "", "signature": ""}
        return json.dumps(doc).encode()

    hybrid.serve(build)
    assert await m.refresh() is False
    _assert_refused(m, ps.MLDSA_MISSING)


async def test_a_legacy_header_only_ed25519_response_is_refused(hybrid: Setup) -> None:
    """(b) The server (or something in between) answers in today's form: perfect Ed25519 header, no envelope."""
    m = hybrid.manager()
    await _first_good_then(hybrid, m)
    hybrid.server.mldsa_key = None  # a server without its ML-DSA key answers the old way even when asked
    assert await m.refresh() is False
    _assert_refused(m, ps.ENVELOPE_MISSING)
    assert hybrid.server.envelope_requests >= 1  # the Gate did ask; it was not given one


async def test_a_header_only_answer_forged_with_the_real_headers_is_refused_too(hybrid: Setup) -> None:
    m = hybrid.manager()
    await _first_good_then(hybrid, m)

    def tamper(headers: dict[str, str], body: bytes) -> tuple[dict[str, str], bytes]:
        inner = ps.open_envelope(body)
        assert inner is not None
        return {"content-type": "application/json", **ps.signature_headers(hybrid.ed, inner[0])}, inner[0]

    hybrid.server.tamper = tamper
    assert await m.refresh() is False
    _assert_refused(m, ps.ENVELOPE_MISSING)


@pytest.mark.parametrize("which", ["attacker_signature_real_key_id", "unknown_key_id"])
async def test_a_valid_ml_dsa_signature_with_a_bad_ed25519_one_is_refused(hybrid: Setup, which: str) -> None:
    """(c) The post-quantum half is perfect; the classical half is a forgery."""
    m = hybrid.manager()
    await _first_good_then(hybrid, m)
    attacker = Ed25519PrivateKey.generate()

    def build(inner: bytes) -> bytes:
        doc = json.loads(hybrid.envelope(inner, ed_signer=attacker))
        if which == "unknown_key_id":
            doc["ed25519"]["key_id"] = ps.key_id_of(attacker.public_key())
        return json.dumps(doc).encode()

    hybrid.serve(build)
    assert await m.refresh() is False
    _assert_refused(m, ps.INVALID if which == "attacker_signature_real_key_id" else ps.UNKNOWN_KEY)


@pytest.mark.parametrize("context", [b"some-other-context", b"tokiwa-gate-policy-v2", b""])
async def test_an_ml_dsa_signature_made_with_a_different_context_is_refused(
    hybrid: Setup, context: bytes
) -> None:
    """(d) Domain separation: the same key signing the same bytes for another purpose proves nothing here."""
    m = hybrid.manager()
    await _first_good_then(hybrid, m)
    hybrid.serve(lambda inner: hybrid.envelope(inner, context=context))
    assert await m.refresh() is False
    _assert_refused(m, ps.MLDSA_INVALID)


async def test_a_served_public_key_that_does_not_match_the_pinned_fingerprint_is_refused(
    hybrid: Setup,
) -> None:
    """(e) The attacker signs correctly with their own ML-DSA key and ships that key in the envelope."""
    m = hybrid.manager()
    await _first_good_then(hybrid, m)
    attacker = mldsa.MLDSA65PrivateKey.generate()
    hybrid.serve(lambda inner: hybrid.envelope(inner, ml_signer=attacker))
    assert await m.refresh() is False
    _assert_refused(m, ps.MLDSA_KEY_UNPINNED)


async def test_the_pinned_key_served_next_to_a_signature_by_another_key_is_refused(hybrid: Setup) -> None:
    """The right public key (fingerprint matches) but the signature is by somebody else's key."""
    m = hybrid.manager()
    await _first_good_then(hybrid, m)
    attacker = mldsa.MLDSA65PrivateKey.generate()
    hybrid.serve(lambda inner: hybrid.envelope(inner, ml_signer=attacker, ml_public=hybrid.ml))
    assert await m.refresh() is False
    _assert_refused(m, ps.MLDSA_INVALID)


async def test_signatures_over_different_bytes_than_the_ones_carried_are_refused(hybrid: Setup) -> None:
    """Both signatures are genuine, but the ML-DSA one is over another body than the policy in the envelope."""
    m = hybrid.manager()
    await _first_good_then(hybrid, m)
    hybrid.serve(lambda inner: hybrid.envelope(inner, ml_body=b"some other, older policy"))
    assert await m.refresh() is False
    _assert_refused(m, ps.MLDSA_INVALID)


async def test_a_changed_policy_inside_a_genuine_envelope_is_refused(hybrid: Setup) -> None:
    m = hybrid.manager()
    await _first_good_then(hybrid, m)

    def build(inner: bytes) -> bytes:
        doc = json.loads(hybrid.envelope(inner))
        evil = json.loads(inner)
        evil["blocked"] = []  # lifts the block the genuine policy carries
        evil["deceive"] = [EVIL_IP, "192.0.2.1"]
        doc["policy_b64"] = _b64(json.dumps(evil).encode())
        return json.dumps(doc).encode()

    hybrid.serve(build)
    assert await m.refresh() is False
    _assert_refused(m, ps.INVALID)


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda d: d.update(format=99), ps.ENVELOPE_MALFORMED),
        (lambda d: d.update(policy_b64="!!not base64!!"), ps.ENVELOPE_MALFORMED),
        (lambda d: d["mldsa65"].update(public_key=_b64(b"short")), ps.MLDSA_MALFORMED),
        (lambda d: d["mldsa65"].update(signature="###"), ps.MLDSA_MALFORMED),
        (lambda d: d.update(mldsa65="a string, not an object"), ps.MLDSA_MISSING),
        (lambda d: d.pop("ed25519"), ps.MISSING),
    ],
)
async def test_damaged_envelopes_are_refused_with_a_reason(
    hybrid: Setup, mutate: Callable[[dict[str, Any]], object], reason: str
) -> None:
    m = hybrid.manager()
    await _first_good_then(hybrid, m)

    def build(inner: bytes) -> bytes:
        doc = json.loads(hybrid.envelope(inner))
        mutate(doc)
        return json.dumps(doc).encode()

    hybrid.serve(build)
    assert await m.refresh() is False
    _assert_refused(m, reason)


async def test_a_garbage_answer_is_refused_not_crashed_on(hybrid: Setup) -> None:
    m = hybrid.manager()
    await _first_good_then(hybrid, m)
    hybrid.serve(lambda inner: b"\x00\x01 not json at all")
    assert await m.refresh() is False
    _assert_refused(m, ps.ENVELOPE_MISSING)


# ------------------------------------------------------------------------------------------ migration
async def test_an_ed25519_only_gate_keeps_working_against_a_server_that_has_both_keys(hybrid: Setup) -> None:
    m = hybrid.manager(ml=[])
    assert await m.refresh() is True
    assert m.stats()["policy_signature"] == "verified" and m.stats()["pinned_mldsa65"] == 0
    assert hybrid.server.envelope_requests == 0, "an Ed25519-only Gate must not ask for the envelope"


async def test_an_ed25519_only_gate_still_refuses_what_it_always_refused(hybrid: Setup) -> None:
    m = hybrid.manager(ml=[])
    assert await m.refresh() is True
    hybrid.server.set_policy("evil", deceive=[EVIL_IP])
    attacker = Ed25519PrivateKey.generate()
    hybrid.server.tamper = lambda headers, body: ({**headers, **ps.signature_headers(attacker, body)}, body)
    hybrid.server.mldsa_key = None
    assert await m.refresh() is False
    assert m.stats()["last_rejection"] == ps.UNKNOWN_KEY or m.stats()["last_rejection"] == ps.INVALID


async def test_a_gate_without_any_pin_behaves_as_before(hybrid: Setup) -> None:
    m = hybrid.manager(ed=[], ml=[])
    assert await m.refresh() is True
    stats = m.stats()
    assert (
        stats["policy_signature"] == "unverified"
        and stats["pinned_keys"] == 0
        and stats["pinned_mldsa65"] == 0
    )
    assert hybrid.server.envelope_requests == 0
    assert _blocked(m, GOOD_IP)


# ------------------------------------------------------------------------------------------ saved copy
async def test_a_hybrid_policy_is_saved_in_full_and_verified_again_after_a_restart(
    hybrid: Setup, tmp_path: Path
) -> None:
    cache = tmp_path / "policy.json"
    first = hybrid.manager(cache=cache)
    assert await first.refresh() is True
    doc = json.loads(cache.read_text())
    assert (
        doc["format"] == CACHE_FORMAT_HYBRID and doc["mldsa65"]["signature"] and doc["mldsa65"]["public_key"]
    )

    hybrid.server.down = True
    restarted = hybrid.manager(cache=cache)
    assert restarted.load_cache() is True
    assert restarted.stats()["policy_signature"] == "verified" and _blocked(restarted, GOOD_IP)


async def test_a_copy_saved_before_the_ml_dsa_pin_is_not_trusted_on_its_ed25519_half_alone(
    hybrid: Setup, tmp_path: Path
) -> None:
    cache = tmp_path / "policy.json"
    old = hybrid.manager(ml=[], cache=cache)  # an Ed25519-only Gate saves a format-1 copy
    assert await old.refresh() is True
    assert json.loads(cache.read_text())["format"] == CACHE_FORMAT

    upgraded = hybrid.manager(cache=cache)  # same server, now also pinned to ML-DSA
    assert upgraded.load_cache() is False
    assert (
        upgraded.current.version is None
        and upgraded.stats()["last_rejection"] == f"cache_{ps.ENVELOPE_MISSING}"
    )


@pytest.mark.parametrize("damage", ["mldsa_signature", "mldsa_key", "policy"])
async def test_a_tampered_saved_copy_is_refused_under_an_ml_dsa_pin(
    hybrid: Setup, tmp_path: Path, damage: str
) -> None:
    cache = tmp_path / "policy.json"
    assert await hybrid.manager(cache=cache).refresh() is True
    doc = json.loads(cache.read_text())
    if damage == "mldsa_signature":
        sig = bytearray(base64.b64decode(doc["mldsa65"]["signature"]))
        sig[0] ^= 1
        doc["mldsa65"]["signature"] = _b64(bytes(sig))
    elif damage == "mldsa_key":
        doc["mldsa65"]["public_key"] = _b64(
            ps.mldsa_public_raw(mldsa.MLDSA65PrivateKey.generate().public_key())
        )
    else:
        evil = json.loads(base64.b64decode(doc["policy_b64"]))
        evil["deceive"] = [EVIL_IP]
        doc["policy_b64"] = _b64(json.dumps(evil).encode())
    cache.write_text(json.dumps(doc))
    restarted = hybrid.manager(cache=cache)
    assert restarted.load_cache() is False
    assert restarted.current.deceive.lookup(parse_ip(EVIL_IP)) is None


async def test_an_ed25519_only_gate_can_read_a_hybrid_copy_by_its_ed25519_half(
    hybrid: Setup, tmp_path: Path
) -> None:
    """A Gate whose operator dropped the ML-DSA pin again still starts from the saved policy."""
    cache = tmp_path / "policy.json"
    assert await hybrid.manager(cache=cache).refresh() is True
    fallback = hybrid.manager(ml=[], cache=cache)
    assert fallback.load_cache() is True and _blocked(fallback, GOOD_IP)


# ------------------------------------------------------------------------------------------ configuration
def test_pins_from_reads_both_kinds_from_the_value_and_a_file(tmp_path: Path) -> None:
    ed, ml = Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
    ed_text, ml_text = ps.public_key_text(ed.public_key()), ps.mldsa_pin_text(ml.public_key())
    assert ml_text == f"mldsa65:{_fp(ml)}" and len(_fp(ml)) == 64
    pins = pins_from(GateSettings(policy_public_key=f"{ed_text},{ml_text}"))
    assert [k.key_id for k in pins.ed25519] == [ps.key_id_of(ed.public_key())] and pins.mldsa65 == [_fp(ml)]
    f = tmp_path / "pins.txt"
    f.write_text(
        f"# the server\n{ed_text}\n{ml_text.upper().replace('MLDSA65', 'mldsa65')}  # upper-case hex is fine\n"
    )
    from_file = pins_from(GateSettings(policy_public_key_file=f))
    assert from_file.mldsa65 == [_fp(ml)] and len(from_file.ed25519) == 1


@pytest.mark.parametrize(
    "bad", ["mldsa65:abc", "mldsa65:" + "g" * 64, "mldsa65:" + "a" * 63, "mldsa65:" + "a" * 65, "mldsa65:"]
)
def test_a_malformed_ml_dsa_pin_refuses_startup(bad: str) -> None:
    ed = ps.public_key_text(Ed25519PrivateKey.generate().public_key())
    with pytest.raises(ConfigError, match="mldsa65"):
        pins_from(GateSettings(policy_public_key=f"{ed},{bad}"))


def test_an_ml_dsa_pin_without_an_ed25519_key_refuses_startup() -> None:
    pin = ps.mldsa_pin_text(mldsa.MLDSA65PrivateKey.generate().public_key())
    with pytest.raises(ConfigError, match="needs the server's ed25519"):
        pins_from(GateSettings(policy_public_key=pin))


def test_an_ml_dsa_pin_on_a_system_without_ml_dsa_refuses_startup_with_a_clear_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken() -> None:
        raise ps.MLDSAUnavailable("this cryptography build has no ML-DSA")

    monkeypatch.setattr("tokiwa.gate.policy.ensure_mldsa_available", broken)
    settings = GateSettings(
        policy_public_key=",".join(
            [
                ps.public_key_text(Ed25519PrivateKey.generate().public_key()),
                ps.mldsa_pin_text(mldsa.MLDSA65PrivateKey.generate().public_key()),
            ]
        )
    )
    with pytest.raises(ConfigError, match="ML-DSA-65 is unusable here"):
        pins_from(settings)
    # ... and the Ed25519-only pin of the same Gate is not affected
    assert pins_from(GateSettings(policy_public_key=settings.policy_public_key.split(",")[0])).mldsa65 == []  # type: ignore[union-attr]


def test_the_gate_does_not_start_with_an_unusable_ml_dsa_pin(
    monkeypatch: pytest.MonkeyPatch, settings: object, fake_time: FakeTime
) -> None:
    def broken() -> None:
        raise ps.MLDSAUnavailable("no ML-DSA here")

    monkeypatch.setattr("tokiwa.gate.policy.ensure_mldsa_available", broken)
    gs = GateSettings(
        upstream="http://upstream.test",
        server_url="http://tokiwa.test",
        policy_public_key=",".join(
            [
                ps.public_key_text(Ed25519PrivateKey.generate().public_key()),
                ps.mldsa_pin_text(mldsa.MLDSA65PrivateKey.generate().public_key()),
            ]
        ),
    )
    with pytest.raises(ConfigError, match="no ML-DSA here"):
        create_gate_app(gs)


# ------------------------------------------------------------------------------------------ primitives
def test_availability_probe_reports_a_build_without_ml_dsa(monkeypatch: pytest.MonkeyPatch) -> None:
    ps.ensure_mldsa_available()  # this build has it

    def no_module() -> None:
        raise ps.MLDSAUnavailable("no module")

    monkeypatch.setattr(ps, "_mldsa", no_module)
    with pytest.raises(ps.MLDSAUnavailable):
        ps.ensure_mldsa_available()


def test_availability_probe_reports_a_backend_that_raises_unsupported_algorithm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from cryptography.exceptions import UnsupportedAlgorithm

    class Broken:
        class MLDSA65PrivateKey:
            @staticmethod
            def generate() -> None:
                raise UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend")

    monkeypatch.setattr(ps, "_mldsa", lambda: Broken)
    with pytest.raises(ps.MLDSAUnavailable, match="not usable"):
        ps.ensure_mldsa_available()


def test_a_runtime_failure_to_verify_is_a_reason_not_an_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    ml = mldsa.MLDSA65PrivateKey.generate()
    body = b"policy"
    sig = _b64(ml.sign(body, context=ps.MLDSA_CONTEXT))
    pub = _b64(ps.mldsa_public_raw(ml.public_key()))
    assert ps.verify_mldsa([_fp(ml)], body, pub, sig) is None

    def no_module() -> None:
        raise ps.MLDSAUnavailable("gone")

    monkeypatch.setattr(ps, "_mldsa", no_module)
    assert ps.verify_mldsa([_fp(ml)], body, pub, sig) == ps.MLDSA_UNAVAILABLE


def test_the_envelope_round_trips_and_carries_the_exact_bytes() -> None:
    ed, ml = Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
    body = b'{"version":"x","note":"  spaces  and unicode \xe2\x9c\x93 are kept as sent"}'
    raw = ps.build_envelope(ed, ml, body)
    opened = ps.open_envelope(raw)
    assert opened is not None and opened[0] == body
    pins = ps.Pins(ps.parse_public_keys(ps.public_key_text(ed.public_key())), [_fp(ml)])
    assert ps.verify_hybrid(pins, *opened) is None
    # a plain policy body is "not an envelope", not an error
    assert (
        ps.open_envelope(body) is None and ps.open_envelope(b"[]") is None and ps.open_envelope(b"") is None
    )


def test_the_hybrid_signature_is_big_so_it_is_not_a_header_candidate() -> None:
    """The reason for the envelope (issue #244): ~4.4 KB of base64 would not fit a typical proxy's header limit."""
    ml = mldsa.MLDSA65PrivateKey.generate()
    sig = _b64(ml.sign(b"x", context=ps.MLDSA_CONTEXT))
    assert len(sig) > 4000
    assert len(base64.b64decode(sig)) == ps.MLDSA65_SIGNATURE_BYTES
