"""Decoy matching against path variants a lenient upstream resolves to the same file (audit #54)."""

from __future__ import annotations

from urllib.parse import unquote

import pytest
from gate_helpers import FakeServer, GateFactory, Upstream, asgi_call, events_of, http_scope

from tokiwa.gate.policy import (
    DecoyMatcher,
    fold_overlong,
    match_key,
    normalize_path,
    overlong_target,
    path_anomalies,
)
from tokiwa.schemas.response import DecoyRoute

ROUTES = [
    DecoyRoute(asset_id="env", kind="decoy_path", path="/.env", body="e"),
    DecoyRoute(asset_id="git", kind="decoy_path", path="/.git/config", body="g"),
    DecoyRoute(asset_id="php", kind="decoy_path", path="/admin/config.php", body="p"),
    DecoyRoute(asset_id="dbg", kind="decoy_path", path="/api/internal/debug", body="d"),
    DecoyRoute(asset_id="bak", kind="decoy_path", path="/backup/*", body="b"),
]


def _scope_path(raw_target: str) -> str:
    """What the ASGI server puts in scope['path'] for this raw request target (one percent-decoding)."""
    return unquote(raw_target)


# The repro of L06-03 (raw request targets that used to reach the upstream) + the asset each must hit.
VARIANTS = [
    ("/.ENV", "env"),
    ("/.env;x", "env"),
    ("/.env.", "env"),
    ("/.env%20", "env"),
    ("/.env%00", "env"),
    ("/.env/", "env"),
    ("/%5c.env", "env"),
    ("/x\\..\\.env", "env"),
    ("/x/..;/.env", "env"),
    ("/.env%2f", "env"),
    ("/%252eenv", "env"),
    ("/.git/config;", "git"),
    ("/.GIT/Config", "git"),
    ("/API/internal/debug", "dbg"),
    ("/api/internal/debug/", "dbg"),
    ("/admin/config.php%3b.css", "php"),
    ("/admin/config.php::$DATA", "php"),
    ("/BACKUP/db.sql", "bak"),
    ("/backup", "bak"),
    ("/backup;x/db.sql", "bak"),
]


@pytest.mark.parametrize(("target", "asset"), VARIANTS)
def test_variants_hit_the_decoy(target: str, asset: str) -> None:
    matcher, rejected = DecoyMatcher.build(ROUTES)
    assert rejected == []
    hit = matcher.match(_scope_path(target))
    assert hit is not None and hit.asset_id == asset, target


@pytest.mark.parametrize(
    "target", ["/.env.bak", "/.envx", "/admin/config.php.bak", "/backups/x", "/", "/x.env"]
)
def test_other_paths_do_not(target: str) -> None:
    matcher, _ = DecoyMatcher.build(ROUTES)
    assert matcher.match(_scope_path(target)) is None


def test_routes_that_reduce_to_the_root_are_rejected() -> None:
    """A route the server let through (normalize_path keeps "/;x") must not take over the home page here."""
    routes = [
        DecoyRoute(asset_id=p, kind="decoy_path", path=p, body="x") for p in ("/;x", "/%2e", "/ ", "/.env")
    ]
    matcher, rejected = DecoyMatcher.build(routes)
    assert rejected == ["/;x", "/%2e", "/ "]
    assert matcher.match("/") is None and matcher.match("/.env") is not None


def test_normalize_path_itself_is_unchanged() -> None:
    """The server validates and stores decoy paths with normalize_path (deception #65): keep it case-preserving."""
    assert normalize_path("/Admin/../.ENV") == "/.ENV"
    assert normalize_path("/a;x/") == "/a;x/"
    assert match_key("/Admin/../.ENV") == "/.env"


def test_path_anomalies() -> None:
    assert path_anomalies("/.env") == []
    assert path_anomalies("/a/..;/.env") == ["semicolon"]
    assert path_anomalies("/%2eenv") == ["double_encoding"]
    assert path_anomalies("/x\\y") == ["backslash"]
    assert path_anomalies("/.env\x00") == ["nul"]
    assert path_anomalies("/.env.") == ["trailing_dot_or_space"]
    assert path_anomalies("/��env") == ["invalid_utf8"]
    assert path_anomalies("/a/./b/../c") == []


async def test_gate_serves_the_decoy_for_a_variant(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1", decoys=ROUTES)
    app, gate = await make_gate()
    sent = await asgi_call(app, http_scope("/.env;x", b"/.env;x"))
    assert sent[0]["status"] == 200 and sent[1]["body"] == b"e"
    assert upstream.requests == []
    http_event, trip = await events_of(gate, fake_server)
    assert trip["deception"]["asset_id"] == "env"
    assert http_event["http"]["path"] == "/.env;x"  # recorded as sent
    assert "gate:path_anomaly" in http_event["tags"]
    assert http_event["labels"]["gate.path_anomaly"] == "semicolon"


# ---------------------------------------------------------------------------- overlong UTF-8 (#213)
# raw request target -> decoy asset. uvicorn decodes %c0%af to U+FFFD U+FFFD, so the matcher needs the raw target.
OVERLONG = [
    ("/static/..%c0%af.env", "env"),  # 2-byte "/"
    ("/static/..%C0%AF.env", "env"),
    ("/%c0%ae%c0%ae/.env", "env"),  # 2-byte "." "."
    ("/static/%c0%ae%c0%ae%c0%af.git/config", "git"),
    ("/x/..%c1%9c.env", "env"),  # 2-byte "\\" (IIS)
    ("/static/..%e0%80%af.env", "env"),  # 3-byte "/"
    ("/static/..%f0%80%80%af.env", "env"),  # 4-byte "/"
    ("/.env%c0%80", "env"),  # 2-byte NUL: dropped like %00
    ("/%c0%ae%c0%aeenv", None),  # "..env" is not a decoy
    ("/backup%c0%afdb.sql", "bak"),
    ("/%25c0%25ae%25c0%25ae/.env", "env"),  # double-encoded: arrives in scope['path'] as a literal %c0%ae
]


@pytest.mark.parametrize(("target", "asset"), OVERLONG)
def test_overlong_forms_hit_the_decoy(target: str, asset: str | None) -> None:
    matcher, _ = DecoyMatcher.build(ROUTES)
    hit = matcher.match(_scope_path(target), target.encode())
    assert (hit.asset_id if hit else None) == asset, target


def test_overlong_needs_the_raw_target() -> None:
    """Without it the matcher only has U+FFFD (the old behaviour): documents why match() takes raw_path."""
    matcher, _ = DecoyMatcher.build(ROUTES)
    assert matcher.match(_scope_path("/static/..%c0%af.env")) is None


def test_fold_overlong_leaves_valid_and_other_sequences_alone() -> None:
    assert fold_overlong("/%E3%81%82") == "/%E3%81%82"  # a real UTF-8 character
    assert fold_overlong("/%c3%a9") == "/%c3%a9"  # 2-byte, but not overlong (U+00E9)
    assert (
        fold_overlong("/%c0") == "/%c0" and fold_overlong("/%c0%41") == "/%c0%41"
    )  # truncated / not a continuation
    assert fold_overlong("/%e0%a0%80") == "/%e0%a0%80"  # U+0800: the shortest valid 3-byte form
    assert fold_overlong("/%c0%af") == "/%2f"
    assert overlong_target(b"/a%c0%afb?x=%c0%af") == "/a/b"
    assert overlong_target(b"/plain%20path") is None
    assert match_key("/%E3%81%82") == match_key("/\u3042")


def test_overlong_percent_is_folded_to_a_percent_not_decoded_twice() -> None:
    # %c0%a5 is an overlong "%": it must not start a new escape ("%c0%a5" + "2e" -> "%2e" -> ".")
    assert match_key(unquote("/%25c0%25a52e")) == "/%2e"


def test_path_anomalies_name_overlong_utf8() -> None:
    raw = b"/a/..%c0%af.env"
    assert path_anomalies(unquote(raw.decode()), raw) == ["invalid_utf8", "overlong_utf8"]
    assert path_anomalies(unquote(raw.decode())) == ["invalid_utf8"]  # path alone: only the replacement chars
    assert path_anomalies("/%c0%ae/x") == ["double_encoding", "overlong_utf8"]
    bad = b"/a/%ff.env"  # a stray byte is invalid UTF-8, not overlong
    assert path_anomalies(unquote(bad.decode()), bad) == ["invalid_utf8"]


async def test_gate_serves_the_decoy_for_an_overlong_variant(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1", decoys=ROUTES)
    app, gate = await make_gate()
    target = "/static/..%c0%af.env"
    sent = await asgi_call(app, http_scope(_scope_path(target), target.encode()))
    assert sent[0]["status"] == 200 and sent[1]["body"] == b"e"
    assert upstream.requests == []
    http_event, trip = await events_of(gate, fake_server)
    assert trip["deception"]["asset_id"] == "env"
    assert "gate:path_anomaly" in http_event["tags"]
    assert "overlong_utf8" in http_event["labels"]["gate.path_anomaly"]


async def test_gate_passes_a_harmless_overlong_path_to_the_upstream(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1", decoys=ROUTES)
    app, _gate = await make_gate()
    target = "/static/a%c0%afb.css"  # overlong, but not a decoy: forwarded unchanged (raw target)
    sent = await asgi_call(app, http_scope(_scope_path(target), target.encode()))
    assert sent[1]["body"] != b"e"
    assert len(upstream.requests) == 1  # reached the real application
