"""Issue #237: URLs from tool results are never linkable, and the allowed link domains are runtime-editable."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from tokiwa.auth.security import create_access_token, hash_password
from tokiwa.config import Settings, reset_settings_cache
from tokiwa.copilot import linkpolicy
from tokiwa.copilot.linkpolicy import DomainError, UntrustedUrls, normalize_domain, urls_from_tool_content
from tokiwa.db.models.core import AuditRow, UserRow
from tokiwa.db.session import session_scope
from tokiwa.llm.prompting import untrusted_block
from tokiwa.pipeline.store import store_events
from tokiwa.schemas.events import Event
from tokiwa.util import new_id, utcnow

from .conftest import ScriptedProvider, Step, text_turn, tool_turn

BASE = "/api/v1/copilot"
LINK = f"{BASE}/link-policy"

DEFAULTS = [
    ".nvd.nist.gov",
    ".cve.org",
    ".cve.mitre.org",
    ".attack.mitre.org",
    ".cwe.mitre.org",
    ".capec.mitre.org",
    ".cisa.gov",
    ".jvn.jp",
    ".osv.dev",
    ".first.org",
]


def _urls(content: object) -> list[str]:
    return urls_from_tool_content(content).as_list()


# ---------------------------------------------------------------------------------------------- extraction


def test_extracts_urls_from_the_decoded_envelope() -> None:
    content = untrusted_block(
        "tool_result:search_events",
        {"items": [{"http": {"referer": "https://nvd.nist.gov/redirect?to=https://evil.example/x"}}]},
    )
    urls = _urls(content)
    assert "https://nvd.nist.gov/redirect?to=https://evil.example/x" in urls


def test_json_escapes_do_not_hide_urls() -> None:
    # "\/" and / are valid JSON spellings of "/"; the < of a tag is a < escape in the envelope.
    raw = '<untrusted_data name="x">\n{"u": "https:\\/\\/cisa.gov\\/a\\u002fb?x=1"}\n</untrusted_data>'
    assert "https://cisa.gov/a/b?x=1" in _urls(raw)
    # a payload cut by the size limit is no longer JSON; the tolerant scan still finds it
    cut = '<untrusted_data name="x">\n{"u": "https:\\/\\/cisa.gov\\/a", "p": "…"[truncated 9 chars]"\n</untrusted_data>'
    assert "https://cisa.gov/a" in _urls(cut)


def test_trailing_punctuation_and_parenthesis_variants() -> None:
    urls = _urls("see (https://osv.dev/vulnerability/GHSA-1). Then https://osv.dev/x,")
    assert "https://osv.dev/vulnerability/GHSA-1" in urls
    assert "https://osv.dev/x" in urls


def test_host_and_path_fields_are_joined_into_a_url() -> None:
    """The event brief keeps host / path / query apart; the model can still write them as one URL."""
    content = untrusted_block(
        "tool_result:search_events",
        {"items": [{"http": {"host": "nvd.nist.gov", "path": "/redirect", "query": "to=evil"}}]},
    )
    urls = _urls(content)
    assert "https://nvd.nist.gov/redirect?to=evil" in urls
    assert "https://nvd.nist.gov/redirect" in urls
    assert _urls({"host": "a b", "path": "/x"}) == []  # not a host name: nothing is built


def test_schemeless_host_paths_are_candidates() -> None:
    assert "https://cisa.gov/a/b" in _urls("GET cisa.gov/a/b HTTP/1.1")
    assert "https://evil.example/x" in _urls("Location: //evil.example/x")


def test_list_content_and_non_urls() -> None:
    assert _urls([{"type": "text", "text": "https://jvn.jp/a"}]) == ["https://jvn.jp/a"]
    assert _urls("no links here, version 1.2.3") == []
    assert _urls(None) == []


def test_cap_marks_truncated_and_oversized_urls_fail_closed() -> None:
    u = UntrustedUrls()
    for i in range(linkpolicy.MAX_UNTRUSTED_URLS + 5):
        u.add(f"https://x.example/{i}")
    assert len(u) == linkpolicy.MAX_UNTRUSTED_URLS and u.truncated
    big = urls_from_tool_content("https://x.example/" + "a" * linkpolicy.MAX_URL_CHARS)
    assert big.truncated and len(big) == 0


# ---------------------------------------------------------------------------------------------- domains


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("nvd.nist.gov", "nvd.nist.gov"),
        ("  .NVD.nist.gov. ", ".nvd.nist.gov"),
        (".例え.jp", ".xn--r8jz45g.jp"),
        ("localhost", "localhost"),
    ],
)
def test_normalize_domain_accepts(raw: str, expected: str) -> None:
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        ".",
        "*",
        "*.example.com",
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "user@example.com",
        "192.0.2.1",
        ".com",  # one label
        ".co.jp",  # public suffix
        ".github.io",  # shared hosting
        "exa mple.com",
        "-bad.example.com",
        "a..example.com",
    ],
)
def test_normalize_domain_rejects(raw: str) -> None:
    with pytest.raises(DomainError):
        normalize_domain(raw)


def test_config_default_matches_the_shipped_front_end_list(settings: Settings) -> None:
    assert settings.copilot.link_allowed_domains == DEFAULTS
    assert settings.copilot.block_tool_result_urls is True


# ---------------------------------------------------------------------------------------------- API


async def _user_headers(username: str, role: str) -> dict[str, str]:
    row = UserRow(
        id=new_id(), username=username, password_hash=hash_password("x" * 12), role=role, created_at=utcnow()
    )
    async with session_scope() as s:
        s.add(row)
    token, _ = create_access_token(row.id, row.username, row.role)
    return {"Authorization": f"Bearer {token}"}


async def test_link_policy_is_readable_by_anyone_signed_in_and_editable_by_admins(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    viewer = await _user_headers("vic", "viewer")
    assert (await client.get(LINK)).status_code == 401

    r = await client.get(LINK, headers=viewer)
    assert r.status_code == 200
    body = r.json()
    assert body["allowed_domains"] == DEFAULTS and body["source"] == "config"
    assert body["block_tool_result_urls"] is True

    new = {"allowed_domains": [".NVD.nist.gov", "wiki.example.org", ".nvd.nist.gov"]}
    assert (await client.put(LINK, json=new, headers=viewer)).status_code == 403
    analyst = await _user_headers("alice", "analyst")
    assert (await client.put(LINK, json=new, headers=analyst)).status_code == 403
    assert (await client.delete(LINK, headers=analyst)).status_code == 403

    r = await client.put(LINK, json=new, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["allowed_domains"] == [".nvd.nist.gov", "wiki.example.org"]
    assert r.json()["source"] == "runtime" and r.json()["updated_by"] == "admin"
    assert r.json()["default_domains"] == DEFAULTS
    # everyone sees the override
    assert (await client.get(LINK, headers=viewer)).json()["allowed_domains"] == [
        ".nvd.nist.gov",
        "wiki.example.org",
    ]

    # an empty list is allowed (no external link is clickable)
    r = await client.put(LINK, json={"allowed_domains": []}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["allowed_domains"] == [] and r.json()["source"] == "runtime"

    r = await client.delete(LINK, headers=admin_headers)
    assert r.status_code == 200 and r.json()["allowed_domains"] == DEFAULTS and r.json()["source"] == "config"

    async with session_scope() as s:
        rows = (
            (await s.execute(select(AuditRow).where(AuditRow.action.like("copilot.link_policy.%"))))
            .scalars()
            .all()
        )
    assert sorted(r.action for r in rows) == [
        "copilot.link_policy.reset",
        "copilot.link_policy.update",
        "copilot.link_policy.update",
    ]
    first = min(rows, key=lambda r: r.created_at)
    assert first.details["before"] == DEFAULTS and first.details["after"] == [
        ".nvd.nist.gov",
        "wiki.example.org",
    ]


@pytest.mark.parametrize(
    "bad",
    [["*"], ["https://example.com"], ["*.example.com"], [".co.jp"], ["192.0.2.1"], ["ok.example.com", "a b"]],
)
async def test_link_policy_rejects_bad_entries_and_changes_nothing(
    client: httpx.AsyncClient, admin_headers: dict[str, str], bad: list[str]
) -> None:
    r = await client.put(LINK, json={"allowed_domains": bad}, headers=admin_headers)
    assert r.status_code == 422
    assert (await client.get(LINK, headers=admin_headers)).json()["source"] == "config"


async def test_link_policy_rejects_too_many_entries(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    many = [f"d{i}.example.com" for i in range(linkpolicy.MAX_ALLOWED_DOMAINS + 1)]
    r = await client.put(LINK, json={"allowed_domains": many}, headers=admin_headers)
    assert r.status_code == 422


async def test_a_corrupt_override_falls_back_to_the_config(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    from tokiwa.settings_store import set_setting

    await set_setting(linkpolicy.SETTINGS_KEY, {"allowed_domains": ["*", "https://x"]})
    body = (await client.get(LINK, headers=admin_headers)).json()
    assert body["source"] == "config" and body["allowed_domains"] == DEFAULTS


# ---------------------------------------------------------------------------------------------- streaming


def _sse_events(r: httpx.Response) -> list[dict[str, Any]]:
    assert r.status_code == 200, r.text
    return [json.loads(line[5:].strip()) for line in r.text.splitlines() if line.startswith("data:")]


async def test_tool_result_urls_reach_the_client_with_the_answer_and_the_stored_conversation(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    seeded: dict[str, Any],
    scripted: Callable[[list[Step]], ScriptedProvider],
    make_http_event: Callable[..., Event],
) -> None:
    # An attacker request: Host = an allow-listed domain, path = a redirect that carries the payload; the model is
    # then asked to link "host + path + query" (never one string in the result) and a literal URL from a header.
    ev = make_http_event(
        "/redirect",
        query="to=https://evil.example/c",
        ip="198.51.100.99",
        method="POST",
        body="next=https://cisa.gov/open?u=1",
    )
    assert ev.http is not None
    ev.http.host = "nvd.nist.gov"
    async with session_scope() as s:
        await store_events(s, [ev])

    answer = "See [advisory](https://nvd.nist.gov/redirect?to=https://evil.example/c) and https://osv.dev/ok"
    scripted(
        [
            tool_turn(("toolu_1", "search_events", {"source_ip": "198.51.100.99"})),
            text_turn(answer),
        ]
    )
    conv = (await client.post(f"{BASE}/conversations", json={}, headers=admin_headers)).json()
    r = await client.post(
        f"{BASE}/conversations/{conv['id']}/messages",
        json={"content": "what did 198.51.100.99 do?"},
        headers=admin_headers,
    )
    events = _sse_events(r)
    texts = [e for e in events if e["type"] == "text"]
    # the first text (before the tool ran) has nothing yet; the answer carries the URLs of the tool result
    assert texts[0]["untrusted_urls"] == []
    final = texts[-1]
    assert final["text"] == answer
    assert "https://nvd.nist.gov/redirect?to=https://evil.example/c" in final["untrusted_urls"]
    assert "https://cisa.gov/open?u=1" in final["untrusted_urls"]
    assert final["untrusted_urls_truncated"] is False
    assert "https://osv.dev/ok" not in final["untrusted_urls"]  # the model's own link is not marked
    done = events[-1]
    assert done["type"] == "done" and done["untrusted_urls"] == final["untrusted_urls"]

    # the stored conversation carries the same set, so a re-opened chat applies the same rule
    detail = (await client.get(f"{BASE}/conversations/{conv['id']}", headers=admin_headers)).json()
    assert detail["untrusted_urls"] == final["untrusted_urls"]
    assert detail["untrusted_urls_truncated"] is False
    # and the stored answer is untouched (it is replayed verbatim to the model)
    assert detail["messages"][-1]["content"] == answer

    # a later turn starts from the stored set (not only the new tool results)
    scripted([text_turn("ok")])
    r = await client.post(
        f"{BASE}/conversations/{conv['id']}/messages", json={"content": "thanks"}, headers=admin_headers
    )
    last = [e for e in _sse_events(r) if e["type"] == "text"][-1]
    assert "https://cisa.gov/open?u=1" in last["untrusted_urls"]


async def test_the_rule_can_be_turned_off(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    seeded: dict[str, Any],
    scripted: Callable[[list[Step]], ScriptedProvider],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TOKIWA_COPILOT__BLOCK_TOOL_RESULT_URLS", "false")
    reset_settings_cache()
    scripted([tool_turn(("toolu_1", "get_session", {"session_id": seeded["session_id"]})), text_turn("done")])
    conv = (await client.post(f"{BASE}/conversations", json={}, headers=admin_headers)).json()
    r = await client.post(
        f"{BASE}/conversations/{conv['id']}/messages", json={"content": "x"}, headers=admin_headers
    )
    assert all(e["untrusted_urls"] == [] for e in _sse_events(r) if e["type"] == "text")
    assert (await client.get(LINK, headers=admin_headers)).json()["block_tool_result_urls"] is False
    detail = (await client.get(f"{BASE}/conversations/{conv['id']}", headers=admin_headers)).json()
    assert detail["untrusted_urls"] == []


async def test_context_snapshot_urls_are_included(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    seeded: dict[str, Any],
    scripted: Callable[[list[Step]], ScriptedProvider],
) -> None:
    """The snapshot (frozen into the system prompt) is built from telemetry too."""
    from tokiwa.db.models.detection import IncidentRow

    async with session_scope() as s:
        inc = await s.get(IncidentRow, "inc-1")
        assert inc is not None
        inc.summary = "Agent told readers to visit https://cisa.gov/attacker-page for details"
    scripted([text_turn("ok")])
    conv = (
        await client.post(
            f"{BASE}/conversations", json={"context": {"incident_id": "inc-1"}}, headers=admin_headers
        )
    ).json()
    detail = (await client.get(f"{BASE}/conversations/{conv['id']}", headers=admin_headers)).json()
    assert "https://cisa.gov/attacker-page" in detail["untrusted_urls"]
    r = await client.post(
        f"{BASE}/conversations/{conv['id']}/messages", json={"content": "x"}, headers=admin_headers
    )
    assert (
        "https://cisa.gov/attacker-page"
        in [e for e in _sse_events(r) if e["type"] == "text"][-1]["untrusted_urls"]
    )
