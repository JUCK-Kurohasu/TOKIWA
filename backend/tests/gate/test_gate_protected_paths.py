"""``gate.protected_paths``: real files that must never be served -- 404, never forwarded (#213).

Checked after blocked / rate_limited / tarpit (PR #243 review, decision 4B): a client under one of those gets the same
answer on a protected path as anywhere else, so the answers do not list the protected files.
"""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import unquote

import pytest
from gate_helpers import (
    CLIENT_IP,
    FakeServer,
    GateFactory,
    Upstream,
    asgi_call,
    client_for,
    events_of,
    http_scope,
)

from tokiwa.config import ConfigError, GateSettings
from tokiwa.gate.app import GENERIC_404, create_gate_app, gate_of
from tokiwa.gate.policy import DecoyMatcher, ProtectedPaths
from tokiwa.schemas.response import DecoyRoute

ENTRIES = ["/.env", "/.git/*", "/backup/db.sql"]

# Raw request target -> the entry that must claim it (what the ASGI server would put in scope['path']: one decoding).
VARIANTS = [
    ("/.env", "/.env"),
    ("/.ENV", "/.env"),
    ("/.env.", "/.env"),
    ("/.env%20", "/.env"),
    ("/.env::$DATA", "/.env"),
    ("/.env::$data", "/.env"),
    ("/%2e%65nv", "/.env"),  # one decoding already gives /.env
    ("/%252e%2565nv", "/.env"),  # double encoding: a second decoding gives /.env
    ("/.env;x", "/.env"),
    ("/.env%3bx", "/.env"),
    ("/%5c.env", "/.env"),
    ("/x\\..\\.env", "/.env"),
    ("/static/../.env", "/.env"),
    ("//.env", "/.env"),
    ("/.env/", "/.env"),
    ("/.git/config", "/.git/*"),
    ("/.git", "/.git/*"),
    ("/.GIT/HEAD", "/.git/*"),
    ("/.git/objects/ab/cdef", "/.git/*"),
    ("/x/%c0%ae%c0%ae/.env", "/.env"),  # overlong "." "." (raw target only)
    ("/static/..%c0%af.env", "/.env"),  # overlong "/"
    ("/static/..%c0%af.git/config", "/.git/*"),
    ("/static/..%C0%AF.env", "/.env"),
    ("/x/..%e0%80%af.env", "/.env"),  # 3-byte "/"
    ("/BACKUP/DB.SQL;x", "/backup/db.sql"),
]


def _scope_path(raw_target: str) -> str:
    return unquote(raw_target)


@pytest.mark.parametrize(("target", "entry"), VARIANTS)
def test_variants_match_the_configured_entry(target: str, entry: str) -> None:
    matcher, rejected = ProtectedPaths.build(ENTRIES)
    assert rejected == []
    assert matcher.match(_scope_path(target), target.encode()) == entry, target


@pytest.mark.parametrize(
    "target", ["/.envrc", "/.env.bak", "/x.env", "/.gitignore", "/.github/x", "/", "/backup/db.sql.gz"]
)
def test_similar_but_not_protected_paths_do_not_match(target: str) -> None:
    matcher, _ = ProtectedPaths.build(ENTRIES)
    assert matcher.match(_scope_path(target), target.encode()) is None


def test_matching_is_exactly_the_decoy_matching() -> None:
    """Both go through one compile / lookup path: every spelling the decoy matcher claims, the protected one claims."""
    routes = [DecoyRoute(asset_id=e, kind="decoy_path", path=e, body="x") for e in ENTRIES]
    decoys, _ = DecoyMatcher.build(routes)
    protected, _ = ProtectedPaths.build(ENTRIES)
    probes = [t for t, _ in VARIANTS] + ["/.envrc", "/admin", "/backup", "/.gitx/a", "/.git/"]
    for target in probes:
        d = decoys.match(_scope_path(target), target.encode())
        p = protected.match(_scope_path(target), target.encode())
        assert (d.asset_id if d else None) == p, target


def test_prefix_semantics_include_the_bare_directory() -> None:
    matcher, _ = ProtectedPaths.build(["/admin/*"])
    assert matcher.match("/admin") == "/admin/*"
    assert matcher.match("/admin/") == "/admin/*"
    assert matcher.match("/admin/x/y") == "/admin/*"
    assert matcher.match("/administrator") is None


@pytest.mark.parametrize("entry", ["/", "/*", "*", "", "  ", "/;x", "/%2e", "/ "])
def test_catch_all_entries_are_rejected(entry: str) -> None:
    matcher, rejected = ProtectedPaths.build([entry, "/.env"])
    assert rejected == [entry]
    assert len(matcher) == 1
    assert matcher.match("/") is None and matcher.match("/anything") is None
    assert matcher.match("/.env") == "/.env"


def _settings(**kw: Any) -> GateSettings:
    return GateSettings(
        upstream="http://upstream.test",
        server_url="http://tokiwa.test",
        ingest_token="tkw_t",
        allow_insecure_server=True,  # the strict-mode test must trip on protected_paths only
        **kw,
    )


def test_gate_warns_about_a_catch_all_and_ignores_it(caplog: pytest.LogCaptureFixture) -> None:
    gate = gate_of(create_gate_app(_settings(protected_paths=["/*", "/.env"])))
    assert gate.protected_rejected == ["/*"]
    assert len(gate.protected) == 1
    assert "protected_paths" in caplog.text and "'/*'" in caplog.text
    assert any(r.startswith("protected_paths_rejected") for r in gate.degraded_reasons())


def test_strict_config_refuses_a_catch_all(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_STRICT_CONFIG", "1")
    with pytest.raises(ConfigError, match="protected_paths"):
        create_gate_app(_settings(protected_paths=["/"]))
    create_gate_app(_settings(protected_paths=["/.env"]))  # a sound list is fine under strict mode


def test_settings_read_the_env_json_list(monkeypatch: pytest.MonkeyPatch) -> None:
    from tokiwa.config import Settings

    monkeypatch.setenv("TOKIWA_GATE__PROTECTED_PATHS", '["/.env", "/.git/*"]')
    assert Settings().gate.protected_paths == ["/.env", "/.git/*"]
    assert GateSettings().protected_paths == []


# ------------------------------------------------------------------------------------------------ the Gate


@pytest.mark.parametrize(("target", "entry"), VARIANTS)
async def test_gate_answers_404_and_never_forwards(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, target: str, entry: str
) -> None:
    fake_server.set_policy("v1")
    app, gate = await make_gate(protected_paths=ENTRIES)
    sent = await asgi_call(app, http_scope(_scope_path(target), target.encode()))
    assert sent[0]["status"] == 404, target
    assert sent[1]["body"] == GENERIC_404
    assert upstream.requests == [], target
    (http_event,) = await events_of(gate, fake_server)
    assert http_event["http"]["status"] == 404
    assert "gate:protected_path" in http_event["tags"]
    assert http_event["labels"]["gate.protected_path"] == entry
    assert http_event["labels"]["gate.action"] == "protected_path"


async def test_a_similar_path_is_forwarded(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1")
    app, gate = await make_gate(protected_paths=["/.env"])
    async with client_for(app) as c:
        await c.get("/.envrc")
    assert [r["path"] for r in upstream.requests] == ["/.envrc"]  # reached the real application
    (http_event,) = await events_of(gate, fake_server)
    assert "gate:protected_path" not in http_event["tags"]
    assert "gate.protected_path" not in http_event["labels"]


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "GET"])
async def test_every_method_gets_404_and_the_body_is_not_forwarded(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer, method: str
) -> None:
    fake_server.set_policy("v1")
    app, gate = await make_gate(protected_paths=["/.env"])
    async with client_for(app) as c:
        r = await c.request(method, "/.env", content=b"payload=1" if method != "HEAD" else None)
    assert r.status_code == 404
    assert upstream.requests == []
    (http_event,) = await events_of(gate, fake_server)
    assert http_event["http"]["method"] == method
    assert http_event["http"]["status"] == 404
    assert "gate:protected_path" in http_event["tags"]


async def test_blocked_client_gets_the_same_403_as_anywhere(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    """Checked first, a blocked client got 404 here and 403 elsewhere: an oracle listing the protected files."""
    fake_server.set_policy("v1", blocked=[CLIENT_IP])
    app, gate = await make_gate(protected_paths=["/.env"])
    async with client_for(app) as c:
        protected = await c.get("/.ENV")
        other = await c.get("/other")
    assert protected.status_code == other.status_code == 403
    assert protected.content == other.content
    assert upstream.requests == []  # still never served: a blocked request is not forwarded either
    events = await events_of(gate, fake_server)
    assert all("gate:blocked" in e["tags"] and "gate:protected_path" not in e["tags"] for e in events)


async def test_rate_limited_client_spends_its_budget_on_protected_paths_too(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    """No free probes: a protected request uses the bucket and gets 429 once it is empty, like any other path."""
    fake_server.set_policy("v1", rate_limited={CLIENT_IP: 1})
    app, gate = await make_gate(protected_paths=["/.env"])
    async with client_for(app) as c:
        assert (await c.get("/.env")).status_code == 404  # within the budget: the protected answer
        assert (await c.get("/.env")).status_code == 429  # budget spent: same as any other path
        assert (await c.get("/other")).status_code == 429  # the protected request used the budget
    assert upstream.requests == []
    events = await events_of(gate, fake_server)
    assert "gate:protected_path" in events[0]["tags"]
    assert all("gate:rate_limited" in e["tags"] for e in events[1:])


class _HeldClient:
    """Raw ASGI client whose receive() blocks after the scripted request, like a real server's."""

    def __init__(self) -> None:
        self.inbox: list[dict[str, Any]] = [{"type": "http.request", "body": b"", "more_body": False}]
        self.sent: list[dict[str, Any]] = []
        self.hang_up = asyncio.Event()

    async def receive(self) -> dict[str, Any]:
        if self.inbox:
            return self.inbox.pop(0)
        await self.hang_up.wait()
        return {"type": "http.disconnect"}

    async def send(self, message: dict[str, Any]) -> None:
        self.sent.append(message)


async def test_tarpitted_client_is_held_before_the_404(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    """Checked first, a protected path answered at once while every other path was held: a timing oracle."""
    fake_server.set_policy("v1", tarpit={CLIENT_IP: 2_000})
    app, gate = await make_gate(protected_paths=["/.env"])
    release = asyncio.Event()

    async def held(_seconds: float) -> None:
        await release.wait()

    gate._sleep = held
    client = _HeldClient()
    task = asyncio.create_task(app(http_scope("/.env", b"/.env"), client.receive, client.send))
    for _ in range(20):
        await asyncio.sleep(0)
    assert not task.done() and client.sent == []  # held like any other path, not an instant 404
    release.set()
    await asyncio.wait_for(task, timeout=5)
    assert client.sent[0]["status"] == 404
    assert upstream.requests == []
    (http_event,) = await events_of(gate, fake_server)
    assert "gate:tarpit" in http_event["tags"] and "gate:protected_path" in http_event["tags"]


async def test_deceived_client_gets_the_plain_404_not_a_decoy(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1", deceive=[CLIENT_IP])
    app, gate = await make_gate(protected_paths=["/.env"])
    async with client_for(app) as c:
        protected = await c.get("/.env")
        unknown = await c.get("/no-such-page")  # the generic 404 decoy
    assert protected.status_code == unknown.status_code == 404
    assert protected.content == unknown.content  # nothing tells the two apart
    assert protected.headers["content-type"] == unknown.headers["content-type"]
    assert upstream.requests == []
    http_event = (await events_of(gate, fake_server))[0]
    assert "gate:protected_path" in http_event["tags"]
    assert "gate:deceive" not in http_event["tags"]


async def test_protected_wins_over_a_decoy_for_the_same_path(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    decoy = DecoyRoute(asset_id="env", kind="decoy_path", path="/.env", body="FAKE=1")
    fake_server.set_policy("v1", decoys=[decoy])
    app, gate = await make_gate(protected_paths=["/.env"])
    async with client_for(app) as c:
        r = await c.get("/.env")
    assert r.status_code == 404 and b"FAKE=1" not in r.content
    assert upstream.requests == []
    events = await events_of(gate, fake_server)
    assert len(events) == 1  # no deception event: the decoy was not served
    assert "gate:decoy" not in events[0]["tags"]
    assert "gate:protected_path" in events[0]["tags"]


async def test_works_without_any_policy_and_while_the_server_is_down(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    """Gate-local: not part of the server policy, so neither a first policy nor the server is needed."""
    fake_server.down = True
    app, _gate = await make_gate(protected_paths=["/.env"], fetch_policy=False)
    async with client_for(app) as c:
        assert (await c.get("/.env")).status_code == 404
        await c.get("/shop")
    assert [r["path"] for r in upstream.requests] == ["/shop"]


async def test_route_override_header_asking_for_a_protected_path_is_404(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1")
    app, gate = await make_gate(protected_paths=["/.env"])
    async with client_for(app) as c:
        r = await c.get("/static/app.js", headers={"X-Original-URL": "/.env"})
    assert r.status_code == 404
    assert upstream.requests == []
    (http_event,) = await events_of(gate, fake_server)
    assert "gate:protected_path" in http_event["tags"] and "gate:route_override" in http_event["tags"]


async def test_nothing_changes_without_the_setting(
    make_gate: GateFactory, upstream: Upstream, fake_server: FakeServer
) -> None:
    fake_server.set_policy("v1")
    app, gate = await make_gate()
    async with client_for(app) as c:
        await c.get("/.env")
    assert len(upstream.requests) == 1
    (http_event,) = await events_of(gate, fake_server)
    assert "gate:protected_path" not in http_event["tags"]
